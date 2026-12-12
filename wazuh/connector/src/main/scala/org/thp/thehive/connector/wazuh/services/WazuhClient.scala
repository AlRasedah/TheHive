package org.thp.thehive.connector.wazuh.services

import play.api.Logger
import play.api.libs.json._
import play.api.libs.ws.{WSAuthScheme, WSClient, WSRequest, WSResponse}

import java.util.concurrent.atomic.AtomicReference
import scala.concurrent.duration.{DurationInt, FiniteDuration}
import scala.concurrent.{ExecutionContext, Future}
import scala.util.Try

case class WazuhApiError(server: String, status: Int, message: String) extends Exception(s"Wazuh server $server answered $status: $message")

/**
  * Result of an active response request, as reported by the Wazuh API.
  */
case class ActiveResponseResult(affectedAgents: Seq[String], failedAgents: Seq[JsObject], message: String) {
  def status: String =
    if (failedAgents.isEmpty && affectedAgents.nonEmpty) "Success"
    else if (affectedAgents.nonEmpty) "PartialFailure"
    else "Failure"
}

/**
  * Minimal client for the Wazuh server API (4.x).
  *
  * Authentication uses a JWT obtained with basic authentication on /security/user/authenticate. The token is cached and
  * renewed before its expiration (Wazuh default lifetime is 900 seconds) or when the API answers 401.
  */
class WazuhClient(val config: WazuhServerConfig, ws: WSClient, tokenLifetime: FiniteDuration = 10.minutes) {
  lazy val logger: Logger                                          = Logger(getClass)
  def name: String                                                 = config.name
  private val cachedToken: AtomicReference[Option[(String, Long)]] = new AtomicReference(None)

  logger.info(s"Add Wazuh server $name (${config.url})")

  private def errorMessage(response: WSResponse): String =
    Try(response.json)
      .toOption
      .flatMap(json => (json \ "detail").asOpt[String].orElse((json \ "message").asOpt[String]).orElse((json \ "title").asOpt[String]))
      .getOrElse(response.statusText)

  private def authenticate()(implicit ec: ExecutionContext): Future[String] =
    ws.url(s"${config.url}/security/user/authenticate")
      .withAuth(config.username, config.password, WSAuthScheme.BASIC)
      .withHttpHeaders("Accept" -> "application/json")
      .post("")
      .flatMap { response =>
        if (response.status == 200)
          (response.json \ "data" \ "token").asOpt[String] match {
            case Some(token) =>
              cachedToken.set(Some(token -> (System.currentTimeMillis() + tokenLifetime.toMillis)))
              Future.successful(token)
            case None => Future.failed(WazuhApiError(name, response.status, "authentication response has no token"))
          }
        else Future.failed(WazuhApiError(name, response.status, s"authentication failed: ${errorMessage(response)}"))
      }

  private def token()(implicit ec: ExecutionContext): Future[String] =
    cachedToken.get() match {
      case Some((t, expiration)) if expiration > System.currentTimeMillis() => Future.successful(t)
      case _                                                                => authenticate()
    }

  /** Run a request with a valid token, renewing it once if the API rejects it. */
  private def call(path: String)(send: WSRequest => Future[WSResponse])(implicit ec: ExecutionContext): Future[JsValue] = {
    def attempt(t: String): Future[WSResponse] =
      send(
        ws.url(s"${config.url}$path")
          .withHttpHeaders("Authorization" -> s"Bearer $t", "Accept" -> "application/json")
      )
    token()
      .flatMap(attempt)
      .flatMap {
        case r if r.status == 401 =>
          cachedToken.set(None)
          authenticate().flatMap(attempt)
        case r => Future.successful(r)
      }
      .flatMap { response =>
        if (response.status >= 200 && response.status < 300) Future.successful(response.json)
        else Future.failed(WazuhApiError(name, response.status, errorMessage(response)))
      }
  }

  private def affectedItems(json: JsValue): Seq[JsObject] = (json \ "data" \ "affected_items").asOpt[Seq[JsObject]].getOrElse(Nil)

  /** API information: version, hostname, ... */
  def info()(implicit ec: ExecutionContext): Future[JsObject] =
    call("/")(_.get()).map(json => (json \ "data").asOpt[JsObject].getOrElse(JsObject.empty))

  def agents(search: Option[String], status: Option[String], limit: Int = 500)(implicit ec: ExecutionContext): Future[Seq[JsObject]] = {
    val params = Seq(
      "limit"                                   -> limit.toString,
      "sort"                                    -> "+id",
      "select"                                  -> "id,name,ip,status,os.name,os.platform,os.version,version,group,lastKeepAlive,node_name"
    ) ++ search.filter(_.nonEmpty).map("search" -> _) ++ status.filter(_.nonEmpty).map("status" -> _)
    call("/agents")(_.withQueryStringParameters(params: _*).get()).map(affectedItems)
  }

  def agent(agentId: String)(implicit ec: ExecutionContext): Future[Option[JsObject]] =
    call("/agents")(_.withQueryStringParameters("agents_list" -> agentId).get()).map(affectedItems(_).headOption)

  /** Commands defined in the manager configuration (ossec.conf &lt;command&gt; blocks). */
  def managerCommands()(implicit ec: ExecutionContext): Future[Seq[JsObject]] =
    call("/manager/configuration")(_.withQueryStringParameters("section" -> "command").get())
      .map { json =>
        affectedItems(json).flatMap { item =>
          (item \ "command").asOpt[Seq[JsObject]].orElse((item \ "command").asOpt[JsObject].map(Seq(_))).getOrElse(Nil)
        }
      }

  /**
    * Run an active response on agents.
    *
    * @param agents    agent IDs. Empty means every agent.
    * @param command   command name or "!script"
    * @param arguments extra arguments given to the script
    * @param alert     alert given to the script (it reads data.srcip, data.dstuser, ...)
    */
  def runActiveResponse(agents: Seq[String], command: String, arguments: Seq[String], alert: JsObject)(implicit
      ec: ExecutionContext
  ): Future[ActiveResponseResult] = {
    val body = Json.obj("command" -> command, "arguments" -> arguments, "alert" -> alert)
    logger.info(s"Wazuh $name: run active response $command on agents ${if (agents.isEmpty) "all" else agents.mkString(",")}")
    call("/active-response") { request =>
      (if (agents.isEmpty) request else request.withQueryStringParameters("agents_list" -> agents.mkString(","))).put(body)
    }.map { json =>
      ActiveResponseResult(
        affectedAgents = (json \ "data" \ "affected_items").asOpt[Seq[String]].getOrElse(Nil),
        failedAgents = (json \ "data" \ "failed_items").asOpt[Seq[JsObject]].getOrElse(Nil),
        message = (json \ "message").asOpt[String].getOrElse("")
      )
    }
  }

  def status()(implicit ec: ExecutionContext): Future[JsObject] =
    info()
      .map { info =>
        Json.obj(
          "name"      -> name,
          "url"       -> config.url,
          "status"    -> "OK",
          "version"   -> (info \ "api_version").asOpt[String],
          "hostname"  -> (info \ "hostname").asOpt[String],
          "dashboard" -> config.dashboardUrl
        )
      }
      .recover {
        case error =>
          Json.obj("name" -> name, "url" -> config.url, "status" -> "ERROR", "error" -> error.getMessage, "dashboard" -> config.dashboardUrl)
      }
}
