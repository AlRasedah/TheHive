package org.thp.thehive.connector.wazuh.services

import org.apache.tinkerpop.gremlin.process.traversal.Order
import org.thp.scalligraph.auth.AuthContext
import org.thp.scalligraph.models.{Database, Entity}
import org.thp.scalligraph.services.VertexSrv
import org.thp.scalligraph.traversal.Graph
import org.thp.scalligraph.traversal.TraversalOps._
import org.thp.scalligraph.{BadRequestError, EntityIdOrName}
import org.thp.thehive.connector.wazuh.models.WazuhAction
import org.thp.thehive.connector.wazuh.services.WazuhAlertMapper.Tags
import org.thp.thehive.models._
import org.thp.thehive.services.AlertOps._
import org.thp.thehive.services.CaseOps._
import org.thp.thehive.services.ObservableOps._
import org.thp.thehive.services._
import play.api.Logger
import play.api.libs.json._

import java.util.Date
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
      agents.getOrElse(Nil).map(_.trim).filter(_.nonEmpty).distinct,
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

  private val agentIdPattern = "^[0-9]{3,8}$"
  private val userPattern    = """^[A-Za-z0-9._@$\\ -]{1,128}$"""

  private def checkValue(command: ActiveResponseCommand, value: Option[String]): Try[Option[(String, String)]] =
    command.parameter match {
      case None => Success(None)
      case Some(parameter) =>
        value match {
          case None => Failure(BadRequestError(s"Command ${command.name} needs a value for $parameter"))
          case Some(v) if parameter.endsWith("ip") && !WazuhAlertMapper.isIp(v) =>
            Failure(BadRequestError(s"$v is not a valid IP address"))
          case Some(v) if parameter.endsWith("user") && !v.matches(userPattern) =>
            Failure(BadRequestError(s"$v is not a valid user name"))
          case Some(v) => Success(Some(parameter -> v))
        }
    }

  private def findCommand(name: String): Try[ActiveResponseCommand] =
    connector.commands.find(_.name == name) match {
      case Some(c)                                               => Success(c)
      case None if connector.allowCustomCommand && name.nonEmpty => Success(ActiveResponseCommand(name, name, name, None, None, Nil, Nil))
      case None                                                  => Failure(BadRequestError(s"Active response command $name is not in the catalog"))
    }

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

  def run(request: ActiveResponseRequest)(implicit authContext: AuthContext, ec: ExecutionContext): Future[JsObject] = {
    val prepared = for {
      client <-
        request.server.fold(connector.defaultClient(authContext.organisation.toString))(connector.client(_, authContext.organisation.toString))
      command <- findCommand(request.command)
      value   <- checkValue(command, request.value)
      _ <-
        if (request.allAgents && request.agents.nonEmpty) Failure(BadRequestError("Give agents or allAgents, not both"))
        else if (!request.allAgents && request.agents.isEmpty) Failure(BadRequestError("At least one agent must be selected"))
        else Success(())
      _       <- request.agents.find(!_.matches(agentIdPattern)).fold[Try[Unit]](Success(()))(a => Failure(BadRequestError(s"$a is not a Wazuh agent ID")))
      context <- contextOf(request)
      // TH4-014: agent count, protected agents, addresses and accounts, rate; last, so that only
      // a response that passed every other check is counted.
      _ <- guard.check(authContext.organisation.toString, request.agents, request.allAgents, command.parameter, request.value)
    } yield (client, command, value, context)

    Future.fromTry(prepared).flatMap {
      case (client, command, value, context) =>
        val alertData = value.fold(Json.obj())(v => Json.obj(v._1 -> v._2))
        val alert     = Json.obj("data" -> alertData)
        val arguments = command.arguments ++ request.arguments
        client
          .runActiveResponse(request.agents, command.command, arguments, alert)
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
          .map {
            case (status, result) =>
              def action(implicit graph: Graph) =
                WazuhAction(
                  server = client.name,
                  commandName = command.name,
                  command = command.command,
                  agents = request.agents,
                  arguments = arguments,
                  parameters = alertData,
                  status = status,
                  result = result,
                  comment = request.comment,
                  contextType = context.map(_._label),
                  contextId = context.map(_._id.toString),
                  organisationId = organisationSrv.currentId
                )
              db.tryTransaction { implicit graph =>
                for {
                  created <- wazuhActionSrv.createEntity(action)
                  _       <- context.fold[Try[Unit]](Success(()))(recordInContext(_, created))
                } yield toJson(created)
              }.get
          }
    }
  }

  private def logMessage(action: WazuhAction with Entity): String = {
    val failed = (action.result \ "failedAgents").asOpt[Seq[JsObject]].getOrElse(Nil)
    val rows = Seq(
      "Status"       -> Some(action.status),
      "Wazuh server" -> Some(action.server),
      "Command"      -> Some(s"`${action.command}`"),
      "Agents"       -> Some(if (action.agents.isEmpty) "all agents" else action.agents.mkString(", ")),
      "Parameter"    -> action.parameters.fields.headOption.map { case (k, v) => s"$k = `${v.asOpt[String].getOrElse(v.toString)}`" },
      "Arguments"    -> Some(action.arguments.mkString(" ")).filter(_.nonEmpty),
      "Wazuh answer" -> (action.result \ "message").asOpt[String],
      "Failed"       -> Some(failed.map(Json.stringify).mkString(", ")).filter(_.nonEmpty),
      "Comment"      -> action.comment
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
    context._label match {
      case "Case" => caseSrv.get(context._id).getOrFail("Case").flatMap(logInCase(_, action))
      case "Alert" =>
        alertSrv.get(context._id).getOrFail("Alert").flatMap(alertSrv.addTags(_, Set(responseTag)))
      case "Observable" =>
        observableSrv.get(context._id).`case`.headOption match {
          case Some(c) => logInCase(c, action)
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
      "status"      -> action.status,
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
