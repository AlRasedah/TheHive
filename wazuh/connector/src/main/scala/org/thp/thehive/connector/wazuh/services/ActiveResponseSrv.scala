package org.thp.thehive.connector.wazuh.services

import org.apache.tinkerpop.gremlin.process.traversal.Order
import org.thp.scalligraph.auth.AuthContext
import org.thp.scalligraph.models.{Database, Entity}
import org.thp.scalligraph.services.VertexSrv
import org.thp.scalligraph.traversal.Graph
import org.thp.scalligraph.traversal.TraversalOps._
import org.thp.scalligraph.{AuthorizationError, BadRequestError, EntityIdOrName}
import org.thp.thehive.connector.wazuh.models.WazuhAction
import org.thp.thehive.connector.wazuh.services.WazuhAlertMapper.Tags
import org.thp.thehive.models._
import org.thp.thehive.services.AlertOps._
import org.thp.thehive.services.CaseOps._
import org.thp.thehive.services.ObservableOps._
import org.thp.thehive.services._
import play.api.Logger
import play.api.libs.json._

import java.net.{InetAddress, URI}
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import javax.inject.{Inject, Singleton}
import scala.concurrent.{ExecutionContext, Future}
import scala.util.{Failure, Success, Try}

@Singleton
class WazuhActionSrv @Inject() () extends VertexSrv[WazuhAction]

case class ActiveResponseRequest(
    server: Option[String],
    command: String,
    agents: Seq[String],
    allAgents: Boolean,
    value: Option[String],
    arguments: Seq[String],
    comment: Option[String],
    contextType: Option[String],
    contextId: Option[String]
)

object ActiveResponseRequest {
  implicit val reads: Reads[ActiveResponseRequest] = Reads[ActiveResponseRequest] { json =>
    for {
      server      <- (json \ "server").validateOpt[String]
      command     <- (json \ "command").validate[String]
      agents      <- (json \ "agents").validateOpt[Seq[String]]
      allAgents   <- (json \ "allAgents").validateOpt[Boolean]
      value       <- (json \ "value").validateOpt[String]
      arguments   <- (json \ "arguments").validateOpt[Seq[String]]
      comment     <- (json \ "comment").validateOpt[String]
      contextType <- (json \ "contextType").validateOpt[String]
      contextId   <- (json \ "contextId").validateOpt[String]
    } yield ActiveResponseRequest(
      server.filter(_.nonEmpty),
      command.trim,
      agents.getOrElse(Nil).map(_.trim.toLowerCase).filter(_.nonEmpty).distinct,
      allAgents.getOrElse(false),
      value.map(_.trim).filter(_.nonEmpty),
      arguments.getOrElse(Nil),
      comment.map(_.trim).filter(_.nonEmpty),
      contextType.map(_.toLowerCase).filter(_.nonEmpty),
      contextId.filter(_.nonEmpty)
    )
  }
}

/** What the SOAR knows about a case, alert or observable that helps to fill an active response. */
case class ResponseContext(
    contextType: String,
    contextId: String,
    title: String,
    servers: Seq[String],
    agents: Seq[JsObject],
    sourceIps: Seq[String],
    ips: Seq[String],
    users: Seq[String],
    rules: Seq[String]
)

object ResponseContext {
  implicit val writes: OWrites[ResponseContext] = Json.writes[ResponseContext]
}

/**
  * Runs Wazuh active responses on behalf of an analyst and keeps a record of each of them:
  *  - a WazuhAction vertex (response history),
  *  - a log in the "Wazuh active response" task when it is run from a case or a case observable,
  *  - a wazuh:response tag when it is run from an alert.
  */
@Singleton
class ActiveResponseSrv @Inject() (
    connector: Connector,
    wazuhActionSrv: WazuhActionSrv,
    caseSrv: CaseSrv,
    alertSrv: AlertSrv,
    observableSrv: ObservableSrv,
    organisationSrv: OrganisationSrv,
    logSrv: LogSrv,
    guard: ActiveResponseGuard,
    db: Database
) {
  lazy val logger: Logger = Logger(getClass)
  val responseTaskTitle   = "Wazuh active response"
  val responseTaskGroup   = "wazuh"

  private def findCommand(name: String): Try[ActiveResponseCommand] =
    ActiveResponseInput.findCommand(connector.commands, connector.allowCustomCommand, name)

  def resolveContext(contextType: String, contextId: String)(implicit graph: Graph, authContext: AuthContext): Try[Product with Entity] =
    contextType match {
      case "case"       => caseSrv.get(EntityIdOrName(contextId)).visible(organisationSrv).getOrFail("Case")
      case "alert"      => alertSrv.get(EntityIdOrName(contextId)).visible(organisationSrv).getOrFail("Alert")
      case "observable" => observableSrv.get(EntityIdOrName(contextId)).visible(organisationSrv).getOrFail("Observable")
      case other        => Failure(BadRequestError(s"Unknown context type $other (expected case, alert or observable)"))
    }

  private def contextOf(request: ActiveResponseRequest)(implicit authContext: AuthContext): Try[Option[Product with Entity]] =
    (request.contextType, request.contextId) match {
      case (Some(t), Some(id)) => db.roTransaction(implicit graph => resolveContext(t, id)).map(Some(_))
      case (None, None)        => Success(None)
      case _                   => Failure(BadRequestError("contextType and contextId must be given together"))
    }

  /** The addresses of a Wazuh server, which its agents must never block (TH4-014). */
  private def managerAddresses(client: WazuhClient): Seq[InetAddress] =
    Try(new URI(client.config.url).getHost)
      .toOption
      .flatMap(Option(_))
      .map(_.stripPrefix("[").stripSuffix("]"))
      .flatMap(host => Try(InetAddress.getAllByName(host).toSeq).toOption)
      .getOrElse(Nil)

  def run(request: ActiveResponseRequest)(implicit authContext: AuthContext, ec: ExecutionContext): Future[JsObject] = {
    val prepared = for {
      client <-
        request.server.fold(connector.defaultClient(authContext.organisation.toString))(connector.client(_, authContext.organisation.toString))
      command <- findCommand(request.command)
      value   <- ActiveResponseInput.checkValue(command, request.value)
      extra   <- ActiveResponseInput.checkArguments(command, request.arguments)
      _ <-
        if (request.allAgents && request.agents.nonEmpty) Failure(BadRequestError("Give agents or allAgents, not both"))
        else if (!request.allAgents && request.agents.isEmpty) Failure(BadRequestError("At least one agent must be selected"))
        else Success(())
      _ <- request
        .agents
        .find(a => !ActiveResponseInput.validAgentId(a))
        .fold[Try[Unit]](Success(()))(a => Failure(BadRequestError(s"$a is not a Wazuh agent ID")))
      context <- contextOf(request)
      // TH4-014: agent count, protected agents, addresses and accounts
      _ <- guard.checkAgents(request.agents, request.allAgents)
      _ <- guard.checkValue(command.parameter, request.value, managerAddresses(client))
      approval = guard.needsApproval(command.name, request.agents, request.allAgents)
      // the rate counts responses sent; one waiting for approval is counted when it is approved
      _ <- if (approval.isEmpty) guard.checkRate(authContext.organisation.toString) else Success(())
    } yield (client, command, value, extra, context, approval)

    Future.fromTry(prepared).flatMap {
      case (client, command, value, extra, context, Some(reason)) =>
        val alertData = value.fold(Json.obj())(v => Json.obj(v._1 -> v._2))
        logger.info(
          s"${authContext.userId} asked for ${command.name} on ${if (request.allAgents) "all agents" else request.agents.mkString(", ")}" +
            s", waiting for a second analyst because $reason"
        )
        Future.fromTry(
          record(
            client.name,
            command,
            request.agents,
            command.arguments ++ extra,
            alertData,
            ActiveResponseSrv.pendingApproval,
            Json.obj("message" -> s"Waiting for a second analyst to approve it: $reason", "approvalReason" -> reason),
            request.comment,
            context
          )
        )
      case (client, command, value, extra, context, None) =>
        val alertData = value.fold(Json.obj())(v => Json.obj(v._1 -> v._2))
        val arguments = command.arguments ++ extra
        send(client, command, request.agents, arguments, alertData).map {
          case (status, result) =>
            record(client.name, command, request.agents, arguments, alertData, status, result, request.comment, context).get
        }
    }
  }

  /** Sends the command to Wazuh; never fails: an error becomes a Failure status. */
  private def send(client: WazuhClient, command: ActiveResponseCommand, agents: Seq[String], arguments: Seq[String], alertData: JsObject)(
      implicit ec: ExecutionContext
  ): Future[(String, JsObject)] =
    client
      .runActiveResponse(agents, command.command, arguments, Json.obj("data" -> alertData))
      .map(result =>
        result.status -> Json.obj(
          "message"        -> result.message,
          "affectedAgents" -> result.affectedAgents,
          "failedAgents"   -> result.failedAgents
        )
      )
      .recover {
        case error =>
          "Failure" -> Json.obj("message" -> error.getMessage, "affectedAgents" -> Seq.empty[String], "failedAgents" -> Seq.empty[JsObject])
      }

  private def record(
      server: String,
      command: ActiveResponseCommand,
      agents: Seq[String],
      arguments: Seq[String],
      alertData: JsObject,
      status: String,
      result: JsObject,
      comment: Option[String],
      context: Option[Product with Entity]
  )(implicit authContext: AuthContext): Try[JsObject] =
    db.tryTransaction { implicit graph =>
      for {
        created <- wazuhActionSrv.createEntity(
          WazuhAction(
            server = server,
            commandName = command.name,
            command = command.command,
            agents = agents,
            arguments = arguments,
            parameters = alertData,
            status = status,
            result = result,
            comment = comment,
            contextType = context.map(_._label),
            contextId = context.map(_._id.toString),
            organisationId = organisationSrv.currentId
          )
        )
        _ <- context.fold[Try[Unit]](Success(()))(recordInContext(_, created))
      } yield toJson(created)
    }

  private def isExpired(action: WazuhAction with Entity): Boolean =
    action.status == ActiveResponseSrv.pendingApproval &&
      action._createdAt.getTime + guard.settings.approvalTtl.toMillis < System.currentTimeMillis()

  private def displayedStatus(action: WazuhAction with Entity): String =
    if (isExpired(action)) ActiveResponseSrv.expired else action.status

  private def pendingAction(actionId: String)(implicit graph: Graph, authContext: AuthContext): Try[WazuhAction with Entity] =
    wazuhActionSrv
      .get(EntityIdOrName(actionId))
      .has(_.organisationId, organisationSrv.currentId)
      .getOrFail("Active response")
      .flatMap { action =>
        if (isExpired(action))
          Failure(BadRequestError(s"This request expired: it waited more than ${guard.settings.approvalTtl.toMinutes} minutes for approval"))
        else if (action.status != ActiveResponseSrv.pendingApproval)
          Failure(BadRequestError(s"This request is not waiting for approval (${action.status})"))
        else Success(action)
      }

  private def review(action: WazuhAction with Entity, status: String, result: JsObject)(implicit
      graph: Graph,
      authContext: AuthContext
  ): Try[WazuhAction with Entity] =
    wazuhActionSrv
      .get(action)
      .update(_.status, status)
      .update(_.result, result)
      .update(_.reviewedBy, Some(authContext.userId))
      .update(_._updatedAt, Some(new Date))
      .update(_._updatedBy, Some(authContext.userId))
      .getOrFail("Active response")

  private val inReview = ConcurrentHashMap.newKeySet[String]()

  /** TH4-014: a second analyst approves a request; it is then checked again and sent. */
  def approve(actionId: String, comment: Option[String])(implicit authContext: AuthContext, ec: ExecutionContext): Future[JsObject] =
    if (!inReview.add(actionId)) Future.failed(BadRequestError("This request is already being reviewed"))
    else {
      val claimed = for {
        (action, client, command) <- db.roTransaction { implicit graph =>
          for {
            action <- pendingAction(actionId)
            _ <-
              if (action._createdBy == authContext.userId)
                Failure(AuthorizationError("A second analyst must approve this request, not the one who asked for it"))
              else Success(())
            client  <- connector.client(action.server, authContext.organisation.toString)
            command <- findCommand(action.commandName)
            _ <-
              if (command.command == action.command) Success(())
              else Failure(BadRequestError(s"The ${command.name} command changed since the request, ask for it again"))
          } yield (action, client, command)
        }
        value = action.parameters.fields.headOption.flatMap(_._2.asOpt[String])
        // the configuration may have changed since the request: check it again, and count it now
        _ <- guard.check(
          authContext.organisation.toString,
          action.agents,
          action.agents.isEmpty,
          command.parameter,
          value,
          managerAddresses(client)
        )
        approved <- db.tryTransaction { implicit graph =>
          review(
            action,
            ActiveResponseSrv.approved,
            Json.obj("message" -> "Approved, being sent to Wazuh", "approvalComment" -> comment)
          )
        }
      } yield (approved, client, command)

      Future
        .fromTry(claimed)
        .flatMap {
          case (action, client, command) =>
            logger.info(s"${authContext.userId} approved ${action.commandName} (${action._id}) asked by ${action._createdBy}")
            send(client, command, action.agents, action.arguments, action.parameters).map {
              case (status, result) =>
                db.tryTransaction { implicit graph =>
                  for {
                    done    <- review(action, status, result ++ Json.obj("approvalComment" -> comment))
                    context <- contextEntity(done)
                    _       <- context.fold[Try[Unit]](Success(()))(recordInContext(_, done))
                  } yield toJson(done)
                }.get
            }
        }
        .andThen { case _ => inReview.remove(actionId) }
    }

  /** TH4-014: an analyst (the requester included) turns a request down; nothing is sent. */
  def reject(actionId: String, comment: Option[String])(implicit authContext: AuthContext): Try[JsObject] =
    if (!inReview.add(actionId)) Failure(BadRequestError("This request is already being reviewed"))
    else
      try db.tryTransaction { implicit graph =>
        for {
          action <- pendingAction(actionId)
          message = s"Rejected by ${authContext.userId}" + comment.fold("")(c => s": $c")
          done    <- review(action, ActiveResponseSrv.rejected, Json.obj("message" -> message, "approvalComment" -> comment))
          context <- contextEntity(done)
          _       <- context.fold[Try[Unit]](Success(()))(recordInContext(_, done))
        } yield {
          logger.info(s"${authContext.userId} rejected ${action.commandName} (${action._id}) asked by ${action._createdBy}")
          toJson(done)
        }
      }
      finally inReview.remove(actionId)

  private def contextEntity(action: WazuhAction with Entity)(implicit graph: Graph, authContext: AuthContext): Try[Option[Product with Entity]] =
    (action.contextType, action.contextId) match {
      case (Some(t), Some(id)) => resolveContext(t.toLowerCase, id).map(Some(_)).recover { case _ => None }
      case _                   => Success(None)
    }

  def pending(implicit graph: Graph, authContext: AuthContext): Seq[JsObject] =
    wazuhActionSrv
      .startTraversal
      .has(_.organisationId, organisationSrv.currentId)
      .has(_.status, ActiveResponseSrv.pendingApproval)
      .sort(_.by("_createdAt", Order.desc))
      .limit(500)
      .toSeq
      .filterNot(isExpired)
      .map(toJson)

  private def logMessage(action: WazuhAction with Entity): String = {
    val failed = (action.result \ "failedAgents").asOpt[Seq[JsObject]].getOrElse(Nil)
    val rows = Seq(
      "Status"       -> Some(action.status),
      "Requested by" -> Some(action._createdBy),
      "Reviewed by"  -> action.reviewedBy,
      "Why approval" -> (action.result \ "approvalReason").asOpt[String],
      "Wazuh server" -> Some(action.server),
      "Command"      -> Some(s"`${action.command}`"),
      "Agents"       -> Some(if (action.agents.isEmpty) "all agents" else action.agents.mkString(", ")),
      "Parameter"    -> action.parameters.fields.headOption.map { case (k, v) => s"$k = `${v.asOpt[String].getOrElse(v.toString)}`" },
      "Arguments"    -> Some(action.arguments.mkString(" ")).filter(_.nonEmpty),
      "Wazuh answer" -> (action.result \ "message").asOpt[String],
      "Failed"       -> Some(failed.map(Json.stringify).mkString(", ")).filter(_.nonEmpty),
      "Comment"      -> action.comment,
      "Review note"  -> (action.result \ "approvalComment").asOpt[String]
    )
    rows
      .collect { case (k, Some(v)) => s"| **$k** | ${v.replace("|", "\\|")} |" }
      .mkString(s"#### Wazuh active response: ${action.commandName}\n\n| | |\n|---|---|\n", "\n", "\n")
  }

  private def logInCase(`case`: Case with Entity, action: WazuhAction with Entity)(implicit graph: Graph, authContext: AuthContext): Try[Unit] =
    for {
      task <-
        caseSrv
          .get(`case`)
          .tasks
          .has(_.title, responseTaskTitle)
          .headOption
          .fold(
            caseSrv
              .createTask(
                `case`,
                Task(
                  title = responseTaskTitle,
                  group = responseTaskGroup,
                  description = Some("Active responses run on Wazuh agents from the SOAR"),
                  status = TaskStatus.InProgress,
                  flag = false,
                  startDate = Some(new Date),
                  endDate = None,
                  order = 0,
                  dueDate = None,
                  assignee = None
                )
              )
              .map(_.task)
          )(Success(_))
      _ <- logSrv.create(Log(logMessage(action), new Date), task, None)
    } yield ()

  private def recordInContext(context: Product with Entity, action: WazuhAction with Entity)(implicit
      graph: Graph,
      authContext: AuthContext
  ): Try[Unit] = {
    val responseTag = Tags("wazuh:response", action.commandName)
    val decided = !Set(ActiveResponseSrv.pendingApproval, ActiveResponseSrv.rejected).contains(action.status)
    context._label match {
      case "Case"                => caseSrv.get(context._id).getOrFail("Case").flatMap(logInCase(_, action))
      case "Alert" if !decided   => Success(())
      case "Alert" =>
        alertSrv.get(context._id).getOrFail("Alert").flatMap(alertSrv.addTags(_, Set(responseTag)))
      case "Observable" =>
        observableSrv.get(context._id).`case`.headOption match {
          case Some(c) => logInCase(c, action)
          case None if !decided => Success(())
          case None =>
            observableSrv.get(context._id).alert.headOption.fold[Try[Unit]](Success(()))(alertSrv.addTags(_, Set(responseTag)))
        }
      case _ => Success(())
    }
  }

  def toJson(action: WazuhAction with Entity): JsObject =
    Json.obj(
      "_id"         -> action._id.toString,
      "_createdAt"  -> action._createdAt,
      "_createdBy"  -> action._createdBy,
      "server"      -> action.server,
      "commandName" -> action.commandName,
      "command"     -> action.command,
      "agents"      -> action.agents,
      "arguments"   -> action.arguments,
      "parameters"  -> action.parameters,
      "status"      -> displayedStatus(action),
      "reviewedBy"  -> action.reviewedBy,
      "result"      -> action.result,
      "comment"     -> action.comment,
      "contextType" -> action.contextType,
      "contextId"   -> action.contextId
    )

  def history(contextId: Option[String], limit: Int)(implicit graph: Graph, authContext: AuthContext): Seq[JsObject] = {
    val actions = wazuhActionSrv.startTraversal.has(_.organisationId, organisationSrv.currentId)
    contextId
      .fold(actions)(id => actions.has(_.contextId, id))
      .sort(_.by("_createdAt", Order.desc))
      .limit(limit.toLong)
      .toSeq
      .map(toJson)
  }

  /** Gather what helps to target an active response from a case, an alert or an observable. */
  def context(contextType: String, contextId: String)(implicit graph: Graph, authContext: AuthContext): Try[ResponseContext] =
    resolveContext(contextType.toLowerCase, contextId).map { entity =>
      val (title, tags, observables) = entity match {
        case c: Case =>
          (s"#${c.number} ${c.title}", c.tags, caseSrv.get(entity._id).observables.toSeq)
        case a: Alert =>
          (a.title, a.tags, alertSrv.get(entity._id).observables.toSeq)
        case o: Observable =>
          val parentTags = observableSrv
            .get(entity._id)
            .`case`
            .headOption
            .map(_.tags)
            .orElse(observableSrv.get(entity._id).alert.headOption.map(_.tags))
          (s"${o.dataType}: ${o.data.getOrElse("")}", parentTags.getOrElse(Nil) ++ o.tags, Seq(o))
        case other => (other._label, Seq.empty[String], Seq.empty[Observable])
      }
      val ipObservables = observables.filter(_.dataType == "ip").filter(_.data.exists(WazuhAlertMapper.isIp))
      val agentIds      = WazuhAlertMapper.tagValues(tags, Tags.agentId)
      val agentNames    = WazuhAlertMapper.tagValues(tags, Tags.agent)
      ResponseContext(
        contextType = entity._label,
        contextId = entity._id.toString,
        title = title,
        servers = WazuhAlertMapper.tagValues(tags, Tags.server),
        agents = agentIds.zipAll(agentNames, "", "").collect { case (id, name) if id.nonEmpty => Json.obj("id" -> id, "name" -> name) },
        sourceIps = ipObservables.filter(o => o.tags.contains(Tags.source) || ipObservables.size == 1).flatMap(_.data).distinct,
        ips = ipObservables.flatMap(_.data).distinct,
        users = observables.filter(_.tags.contains(Tags.userTag)).flatMap(_.data).distinct,
        rules = WazuhAlertMapper.tagValues(tags, Tags.rule)
      )
    }
}

object ActiveResponseSrv {
  val pendingApproval = "PendingApproval"
  val approved        = "Approved"
  val rejected        = "Rejected"
  val expired         = "Expired"
}
