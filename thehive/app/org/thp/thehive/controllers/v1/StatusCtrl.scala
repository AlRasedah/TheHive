package org.thp.thehive.controllers.v1

import akka.actor.ActorSystem
import akka.cluster.ClusterEvent.CurrentClusterState
import akka.cluster.{Cluster, Member}
import org.thp.scalligraph.ScalligraphApplicationLoader
import org.thp.scalligraph.auth.{AuthCapability, AuthSrv, MultiAuthSrv}
import org.thp.scalligraph.controllers.Entrypoint
import org.thp.scalligraph.models.UpdatableSchema
import org.thp.scalligraph.services.config.ApplicationConfig.finiteDurationFormat
import org.thp.scalligraph.services.config.{ApplicationConfig, ConfigItem}
import org.thp.thehive.TheHiveModule
import org.thp.thehive.controllers.StatusAccess
import org.thp.thehive.models.Permissions
import play.api.libs.json.{JsObject, JsString, Json, Writes}
import play.api.mvc.{AbstractController, Action, AnyContent}

import javax.inject.{Inject, Singleton}
import scala.collection.immutable
import scala.concurrent.duration.FiniteDuration

@Singleton
class StatusCtrl @Inject() (
    entrypoint: Entrypoint,
    appConfig: ApplicationConfig,
    authSrv: AuthSrv,
    schemas: immutable.Set[UpdatableSchema],
    system: ActorSystem,
    statusAccess: StatusAccess
) {

  private def getVersion(c: Class[_]): String = Option(c.getPackage.getImplementationVersion).getOrElse("SNAPSHOT")

  val passwordConfig: ConfigItem[String, String] = appConfig.item[String]("datastore.attachment.password", "Password used to protect attachment ZIP")
  def password: String                           = passwordConfig.get
  val streamPollingDurationConfig: ConfigItem[FiniteDuration, FiniteDuration] =
    appConfig.item[FiniteDuration]("stream.longPolling.pollingDuration", "amount of time the UI have to wait before polling the stream")
  def streamPollingDuration: FiniteDuration = streamPollingDurationConfig.get
  val cluster: Cluster                      = Cluster(system)

  implicit val memberWrites: Writes[Member] = Writes[Member] { member =>
    Json.obj(
      "address" -> member.uniqueAddress.address.toString,
      "status"  -> member.status.toString,
      "roles"   -> member.roles
    )
  }
  implicit val clusterStateWrites: Writes[CurrentClusterState] = Writes[CurrentClusterState] { state =>
    Json.obj(
      "members"                -> state.members,
      "unreachable"            -> state.unreachable,
      "seenBy"                 -> state.seenBy.map(_.toString),
      "leader"                 -> state.leader.map(_.toString),
      "unreachableDataCenters" -> state.unreachableDataCenters
      //"roleLeaderMap"          -> state.roleLeaderMap,
    )
  }

  def get: Action[AnyContent] =
    statusAccess(StatusAccess.publicView(fullStatus)) { request =>
      // The Akka cluster addresses are for platform administrators only.
      if (request.isPermitted(Permissions.managePlatform)) fullStatus + ("cluster" -> Json.toJson(cluster.state))
      else fullStatus
    }

  def fullStatus: JsObject =
          Json.obj(
            "versions" -> Json.obj(
              "Scalligraph" -> getVersion(classOf[ScalligraphApplicationLoader]),
              "TheHive"     -> getVersion(classOf[TheHiveModule]),
              "Play"        -> getVersion(classOf[AbstractController])
            ),
            "connectors" -> JsObject.empty,
            "config" -> Json.obj(
              "protectDownloadsWith" -> password,
              "authType" -> (authSrv match {
                case multiAuthSrv: MultiAuthSrv => Json.toJson(multiAuthSrv.providerNames)
                case _                          => JsString(authSrv.name)
              }),
              "capabilities"    -> authSrv.capabilities.map(c => JsString(c.toString)),
              "ssoAutoLogin"    -> authSrv.capabilities.contains(AuthCapability.sso),
              "pollingDuration" -> streamPollingDuration.toMillis
            ),
            "schemaStatus" -> schemas.flatMap(_.schemaStatus).map { schemaStatus =>
              Json.obj(
                "name"            -> schemaStatus.name,
                "currentVersion"  -> schemaStatus.currentVersion,
                "expectedVersion" -> schemaStatus.expectedVersion,
                "error"           -> schemaStatus.error.map(_.getMessage)
              )
            }
          )
}
