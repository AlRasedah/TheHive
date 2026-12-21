package org.thp.thehive.connector.wazuh.services

import org.thp.client.ProxyWSConfig
import org.thp.scalligraph.auth.AuthContext
import org.thp.scalligraph.models.Entity
import org.thp.scalligraph.traversal.Graph
import org.thp.scalligraph.traversal.TraversalOps._
import org.thp.scalligraph.{BadRequestError, CreateError, EntityIdOrName, RichSeq}
import org.thp.thehive.models._
import org.thp.thehive.services.AlertOps._
import org.thp.thehive.services.CaseTemplateOps._
import org.thp.thehive.services._
import play.api.Logger
import play.api.libs.json.{JsObject, Json}
import play.api.libs.ws.ahc.AhcWSClientConfig

import javax.inject.{Inject, Singleton}
import scala.util.{Failure, Success, Try}

/**
  * Creates SOAR alerts from raw Wazuh alerts.
  */
@Singleton
class WazuhAlertSrv @Inject() (
    connector: Connector,
    alertSrv: AlertSrv,
    caseTemplateSrv: CaseTemplateSrv,
    organisationSrv: OrganisationSrv
) {
  lazy val logger: Logger = Logger(getClass)

  /**
    * The Wazuh server the alert comes from: the one named in the request, the one whose name is the manager name, the
    * only one configured for the organisation, or (when no server is configured, ingestion only) the manager name.
    */
  def serverFor(raw: JsObject, serverName: Option[String])(implicit authContext: AuthContext): Try[WazuhServerConfig] = {
    val organisation   = authContext.organisation.toString
    val managerName    = (raw \ "manager" \ "name").asOpt[String].filter(_.nonEmpty)
    lazy val available = connector.clientsFor(organisation).map(_.config)
    serverName match {
      case Some(name) => connector.client(name, organisation).map(_.config)
      case None =>
        available
          .find(s => managerName.contains(s.name))
          .orElse(if (available.size == 1) available.headOption else None)
          .fold[Try[WazuhServerConfig]] {
            if (available.isEmpty)
              Success(
                WazuhServerConfig(
                  managerName.getOrElse("wazuh"),
                  "",
                  "",
                  "",
                  None,
                  WazuhServerConfig.defaultAlertLinkTemplate,
                  Seq("*"),
                  Nil,
                  ProxyWSConfig(AhcWSClientConfig(), None)
                )
              )
            else Failure(BadRequestError("Several Wazuh servers are configured: give the server name with the \"server\" parameter"))
          }(Success(_))
    }
  }

  def ingest(original: JsObject, serverName: Option[String])(implicit graph: Graph, authContext: AuthContext): Try[JsObject] = {
    // Wazuh 5.0 findings (Wazuh Common Schema) are read as 4.x alerts (TH4 Phase 7)
    val raw = WcsNormaliser.normalise(original)
    for {
      organisation <- organisationSrv.current.getOrFail("Organisation")
      server       <- serverFor(raw, serverName)
      config = connector.alertConfig
      draft <- WazuhAlertMapper.toAlert(raw, server, config).fold(error => Failure(BadRequestError(error)), Success(_))
      result <-
        alertSrv
          .startTraversal
          .getBySourceId(draft.alert.`type`, draft.alert.source, draft.alert.sourceRef)
          .inOrganisation(organisation._id)
          .headOption
          .fold(create(draft, organisation, config, WazuhAlertMapper.level(raw)))(existing =>
            Success(Json.obj("status" -> "duplicate", "alertId" -> existing._id.toString))
          )
    } yield result
  }

  private def create(draft: WazuhAlertDraft, organisation: Organisation with Entity, config: WazuhAlertConfig, level: Int)(implicit
      graph: Graph,
      authContext: AuthContext
  ): Try[JsObject] = {
    val caseTemplate = config.caseTemplate.flatMap(ct => caseTemplateSrv.get(EntityIdOrName(ct)).visible.headOption)
    for {
      richAlert <- alertSrv.create(draft.alert, organisation, draft.tags, Nil, caseTemplate)
      observables <- draft.observables.toTry { o =>
        alertSrv
          .createObservable(
            richAlert.alert,
            Observable(o.message, draft.alert.tlp, ioc = o.tags.contains(WazuhAlertMapper.Tags.ioc), sighted = false, None, o.dataType, o.tags),
            o.data
          )
          .map(Some(_))
          .recover {
            case _: CreateError => None
          }
      }
      richCase <-
        if (config.autoCaseLevel.exists(level >= _)) alertSrv.createCase(richAlert, None, organisation).map(Some(_))
        else Success(None)
    } yield {
      logger.info(s"Wazuh alert ${draft.alert.sourceRef} from ${draft.alert.source} imported as ${richAlert._id}")
      Json.obj(
        "status"      -> "created",
        "alertId"     -> richAlert._id.toString,
        "severity"    -> draft.alert.severity,
        "observables" -> observables.flatten.size,
        "caseId"      -> richCase.map(_._id.toString),
        "caseNumber"  -> richCase.map(_.number)
      )
    }
  }
}
