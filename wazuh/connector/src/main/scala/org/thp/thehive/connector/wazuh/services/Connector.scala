package org.thp.thehive.connector.wazuh.services

import akka.actor.ActorSystem
import akka.stream.Materializer
import org.thp.client.ProxyWS
import org.thp.scalligraph.services.config.ApplicationConfig.finiteDurationFormat
import org.thp.scalligraph.services.config.{ApplicationConfig, ConfigItem}
import org.thp.scalligraph.{BadRequestError, NotFoundError}
import org.thp.thehive.models.HealthStatus
import org.thp.thehive.services.{Connector => TheHiveConnector}
import play.api.libs.json.{JsObject, Json}

import javax.inject.{Inject, Singleton}
import scala.concurrent.duration.FiniteDuration
import scala.concurrent.{ExecutionContext, Future}
import scala.util.{Failure, Success, Try}

/**
  * Wazuh connector: Wazuh servers, active response catalog and alert mapping, all read from the "wazuh" configuration.
  */
@Singleton
class Connector @Inject() (appConfig: ApplicationConfig, system: ActorSystem, mat: Materializer, implicit val ec: ExecutionContext)
    extends TheHiveConnector {
  override val name: String = "wazuh"

  val serversConfig: ConfigItem[Seq[WazuhServerConfig], Seq[WazuhClient]] =
    appConfig.mapItem[Seq[WazuhServerConfig], Seq[WazuhClient]](
      "wazuh.servers",
      "Wazuh servers (managers) the SOAR receives alerts from and sends active responses to",
      _.map(config => new WazuhClient(config, new ProxyWS(config.wsConfig, mat)))
    )
  def clients: Seq[WazuhClient] = serversConfig.get

  def clientsFor(organisation: String): Seq[WazuhClient] = clients.filter(_.config.isAvailableFor(organisation))

  def client(serverName: String, organisation: String): Try[WazuhClient] =
    clientsFor(organisation).find(_.name == serverName) match {
      case Some(c) => Success(c)
      case None    => Failure(NotFoundError(s"Wazuh server $serverName is not configured or not available for organisation $organisation"))
    }

  /** The only server, if a single one is configured for this organisation. */
  def defaultClient(organisation: String): Try[WazuhClient] =
    clientsFor(organisation) match {
      case Seq(c) => Success(c)
      case Nil    => Failure(NotFoundError(s"No Wazuh server is available for organisation $organisation"))
      case _      => Failure(BadRequestError("Several Wazuh servers are configured, the server must be given"))
    }

  val commandsConfig: ConfigItem[Seq[ActiveResponseCommand], Seq[ActiveResponseCommand]] =
    appConfig.item[Seq[ActiveResponseCommand]]("wazuh.activeResponse.commands", "Active response commands analysts can run")
  def commands: Seq[ActiveResponseCommand] = commandsConfig.get

  val allowCustomCommandConfig: ConfigItem[Boolean, Boolean] =
    appConfig.item[Boolean]("wazuh.activeResponse.allowCustomCommand", "Allow analysts to run a command that is not in the catalog")
  def allowCustomCommand: Boolean = allowCustomCommandConfig.get

  val alertConfigItem: ConfigItem[WazuhAlertConfig, WazuhAlertConfig] =
    appConfig.item[WazuhAlertConfig]("wazuh.alert", "How Wazuh alerts are turned into SOAR alerts")
  def alertConfig: WazuhAlertConfig = alertConfigItem.get

  val statusCheckIntervalConfig: ConfigItem[FiniteDuration, FiniteDuration] =
    appConfig.item[FiniteDuration]("wazuh.checkStatusInterval", "Interval between two checks of the Wazuh servers status")
  def statusCheckInterval: FiniteDuration = statusCheckIntervalConfig.get

  @volatile private var cachedServers: Seq[JsObject] = Nil
  private def updateStatus(): Unit =
    Future
      .traverse(clients)(_.status())
      .onComplete { result =>
        cachedServers = result.getOrElse(Nil)
        system.scheduler.scheduleOnce(statusCheckInterval)(updateStatus())
        ()
      }
  updateStatus()

  private def serverStatus: String = {
    val states = cachedServers.map(s => (s \ "status").as[String]).toSet
    if (clients.isEmpty) "DISABLED"
    else if (states.isEmpty) "CHECKING"
    else if (states == Set("OK")) "OK"
    else if (states.contains("OK")) "WARNING"
    else "ERROR"
  }

  override def status: JsObject =
    Json.obj(
      "enabled"  -> clients.nonEmpty,
      "status"   -> serverStatus,
      "servers"  -> cachedServers.map(_ - "url" - "error"),
      "commands" -> commands.map(_.name)
    )

  override def health: HealthStatus.Value =
    serverStatus match {
      case "OK" | "DISABLED" | "CHECKING" => HealthStatus.Ok
      case "WARNING"                      => HealthStatus.Warning
      case _                              => HealthStatus.Error
    }

  /** Status with error details, for analysts and administrators. */
  def detailedStatus(organisation: String): JsObject = {
    val names = clientsFor(organisation).map(_.name).toSet
    Json.obj(
      "enabled" -> names.nonEmpty,
      "status"  -> serverStatus,
      "servers" -> cachedServers.filter(s => names.contains((s \ "name").as[String]))
    )
  }
}
