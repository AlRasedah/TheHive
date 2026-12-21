package org.thp.thehive.connector.wazuh.controllers.v1

import org.thp.scalligraph.controllers.{Entrypoint, FieldsParser}
import org.thp.scalligraph.models.Database
import org.thp.scalligraph.BadRequestError
import org.thp.thehive.connector.wazuh.services._
import org.thp.thehive.models.Permissions
import play.api.libs.json.{JsArray, JsObject, Json}
import play.api.mvc.{Action, AnyContent, Results}

import javax.inject.{Inject, Singleton}
import scala.concurrent.{ExecutionContext, Future}
import scala.util.{Failure, Success, Try}

@Singleton
class WazuhCtrl @Inject() (
    entrypoint: Entrypoint,
    db: Database,
    connector: Connector,
    activeResponseSrv: ActiveResponseSrv,
    wazuhAlertSrv: WazuhAlertSrv,
    implicit val ec: ExecutionContext
) {

  def status: Action[AnyContent] =
    entrypoint("wazuh status")
      .auth { request =>
        Success(Results.Ok(connector.detailedStatus(request.organisation.toString)))
      }

  def servers: Action[AnyContent] =
    entrypoint("list wazuh servers")
      .auth { request =>
        val status = connector.detailedStatus(request.organisation.toString)
        Success(Results.Ok((status \ "servers").asOpt[JsArray].getOrElse(JsArray.empty)))
      }

  def commands: Action[AnyContent] =
    entrypoint("list active response commands")
      .authPermitted(Permissions.manageAction) { _ =>
        Success(Results.Ok(Json.obj("commands" -> connector.commands, "allowCustomCommand" -> connector.allowCustomCommand)))
      }

  def managerCommands(server: String): Action[AnyContent] =
    entrypoint("list wazuh manager commands")
      .asyncAuthPermitted(Permissions.manageAction) { request =>
        Future
          .fromTry(connector.client(server, request.organisation.toString))
          .flatMap(_.managerCommands())
          .map(commands => Results.Ok(JsArray(commands)))
      }

  def agents(server: String): Action[AnyContent] =
    entrypoint("list wazuh agents")
      .extract("search", FieldsParser.string.optional.on("search"))
      .extract("status", FieldsParser.string.optional.on("status"))
      .asyncAuthPermitted(Permissions.manageAction) { request =>
        val search: Option[String] = request.body("search")
        val status: Option[String] = request.body("status")
        Future
          .fromTry(connector.client(server, request.organisation.toString))
          .flatMap(_.agents(search, status))
          .map(agents => Results.Ok(JsArray(agents)))
      }

  def runActiveResponse: Action[AnyContent] =
    entrypoint("run wazuh active response")
      .extract("request", FieldsParser.jsObject)
      .asyncAuthPermitted(Permissions.manageAction) { implicit request =>
        val body: JsObject = request.body("request")
        body
          .validate[ActiveResponseRequest]
          .fold(
            errors => Future.failed(BadRequestError(s"Invalid active response request: ${errors.map(_._1).mkString(", ")}")),
            arRequest =>
              activeResponseSrv
                .run(arRequest)
                .map(action =>
                  if ((action \ "status").asOpt[String].contains(ActiveResponseSrv.pendingApproval)) Results.Accepted(action)
                  else Results.Created(action)
                )
          )
      }

  def pendingActiveResponses: Action[AnyContent] =
    entrypoint("list wazuh active responses waiting for approval")
      .authPermittedRoTransaction(db, Permissions.manageAction) { implicit request => implicit graph =>
        Success(Results.Ok(JsArray(activeResponseSrv.pending)))
      }

  def approveActiveResponse(actionId: String): Action[AnyContent] =
    entrypoint("approve wazuh active response")
      .extract("comment", FieldsParser.string.optional.on("comment"))
      .asyncAuthPermitted(Permissions.manageAction) { implicit request =>
        val comment: Option[String] = request.body("comment")
        activeResponseSrv.approve(actionId, comment.map(_.trim).filter(_.nonEmpty)).map(Results.Ok(_))
      }

  def rejectActiveResponse(actionId: String): Action[AnyContent] =
    entrypoint("reject wazuh active response")
      .extract("comment", FieldsParser.string.optional.on("comment"))
      .authPermitted(Permissions.manageAction) { implicit request =>
        val comment: Option[String] = request.body("comment")
        activeResponseSrv.reject(actionId, comment.map(_.trim).filter(_.nonEmpty)).map(Results.Ok(_))
      }

  def history: Action[AnyContent] =
    entrypoint("list wazuh active responses")
      .extract("contextId", FieldsParser.string.optional.on("contextId"))
      .extract("limit", FieldsParser.int.optional.on("limit"))
      .authRoTransaction(db) { implicit request => implicit graph =>
        val contextId: Option[String] = request.body("contextId")
        val limit: Option[Int]        = request.body("limit")
        Success(Results.Ok(JsArray(activeResponseSrv.history(contextId, limit.getOrElse(100).min(1000).max(1)))))
      }

  def context(contextType: String, contextId: String): Action[AnyContent] =
    entrypoint("get wazuh response context")
      .authRoTransaction(db) { implicit request => implicit graph =>
        activeResponseSrv.context(contextType, contextId).map(c => Results.Ok(Json.toJson(c)))
      }

  def ingestAlert: Action[AnyContent] =
    entrypoint("import wazuh alert")
      .extract("alert", FieldsParser.jsObject)
      .extract("server", FieldsParser.string.optional.on("server"))
      .authPermittedTransaction(db, Permissions.manageAlert) { implicit request => implicit graph =>
        val raw: JsObject          = request.body("alert")
        val server: Option[String] = request.body("server")
        // The integration script may wrap the alert: {"server": "...", "alert": {...}}
        val alert: Try[JsObject] =
          (raw \ "alert").asOpt[JsObject] match {
            case Some(a) if (raw \ "rule").isEmpty => Success(a)
            case _ if (raw \ "rule").isDefined     => Success(raw - "server")
            case _                                 => Failure(BadRequestError("The request body is not a Wazuh alert"))
          }
        alert
          .flatMap(wazuhAlertSrv.ingest(_, server))
          .map { result =>
            if ((result \ "status").asOpt[String].contains("created")) Results.Created(result) else Results.Ok(result)
          }
      }
}
