package org.thp.thehive.controllers

import org.thp.scalligraph.auth.AuthSrv
import org.thp.scalligraph.controllers.AuthenticatedRequest
import play.api.libs.json.JsObject
import play.api.mvc._

import javax.inject.{Inject, Singleton}
import scala.concurrent.{ExecutionContext, Future}

/** TH4-006: /api/status and /api/v1/status answer everyone, because the login page needs to know
  * how to sign in. Before this, they also gave anyone the attachment ZIP password, the versions, the
  * connectors and the Akka cluster addresses. Now a caller who is not signed in gets only what the
  * login page uses; a signed-in caller gets the rest.
  */
@Singleton
class StatusAccess @Inject() (actionBuilder: DefaultActionBuilder, authSrv: AuthSrv, implicit val ec: ExecutionContext) {

  def apply(public: => JsObject)(signedIn: AuthenticatedRequest[AnyContent] => JsObject): Action[AnyContent] =
    actionBuilder
      .andThen(authSrv.actionFunction(new ActionFunction[Request, AuthenticatedRequest] {
        override def invokeBlock[A](request: Request[A], block: AuthenticatedRequest[A] => Future[Result]): Future[Result] =
          Future.successful(Results.Ok(public))
        override protected def executionContext: ExecutionContext = ec
      }))
      .async(request => Future(Results.Ok(signedIn(request))))
}

object StatusAccess {

  /** The keys of "config" the login page needs. */
  val publicConfigKeys: Set[String] = Set("authType", "capabilities", "ssoAutoLogin", "pollingDuration", "freeTagDefaultColour")

  def publicView(full: JsObject): JsObject =
    JsObject(
      Seq(
        "versions"     -> JsObject.empty,
        "connectors"   -> JsObject.empty,
        "config"       -> JsObject((full \ "config").asOpt[JsObject].getOrElse(JsObject.empty).fields.filter(f => publicConfigKeys.contains(f._1))),
        "schemaStatus" -> play.api.libs.json.JsArray.empty
      )
    )
}
