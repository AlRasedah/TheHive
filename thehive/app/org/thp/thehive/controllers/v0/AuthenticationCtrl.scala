package org.thp.thehive.controllers.v0

import org.thp.scalligraph.auth.{AuthSrv, RequestOrganisation}
import org.thp.scalligraph.controllers.{Entrypoint, FieldsParser}
import org.thp.scalligraph.models.Database
import org.thp.scalligraph.traversal.TraversalOps._
import org.thp.scalligraph.{AuthenticationError, AuthorizationError, EntityIdOrName, EntityName}
import org.thp.thehive.controllers.v0.Conversion._
import org.thp.thehive.services.UserOps._
import org.thp.thehive.services.UserSrv
import play.api.mvc.{Action, AnyContent, Results}

import javax.inject.{Inject, Singleton}
import scala.concurrent.ExecutionContext
import scala.util.{Failure, Success}
@Singleton
class AuthenticationCtrl @Inject() (
    entrypoint: Entrypoint,
    authSrv: AuthSrv,
    requestOrganisation: RequestOrganisation,
    userSrv: UserSrv,
    db: Database,
    implicit val ec: ExecutionContext
) {

  def logout: Action[AnyContent] =
    entrypoint("logout") { _ =>
      Success(Results.Ok.withNewSession)
    }

  def login: Action[AnyContent] =
    entrypoint("login")
      .extract("login", FieldsParser[String].on("user"))
      .extract("password", FieldsParser[String].on("password"))
      .extract("organisation", FieldsParser[String].optional.on("organisation"))
      .extract("code", FieldsParser[String].optional.on("code")) { implicit request =>
        val login: String                        = request.body("login")
        val password: String                     = request.body("password")
        val organisation: Option[EntityIdOrName] = request.body("organisation").map(EntityIdOrName(_)) orElse requestOrganisation(request)
        val code: Option[String]                 = request.body("code")
        for {
          // TH4-007: a locked account is refused before any provider checks the password, with
          // the same answer as a wrong password, so a locked account is no password oracle.
          _ <- db.roTransaction(implicit graph => userSrv.get(EntityIdOrName(login)).has(_.locked, true).exists) match {
            case true => Failure(AuthenticationError("Authentication failure"))
            case _    => Success(())
          }
          authContext <- authSrv.authenticate(login, password, organisation, code)
          user        <- db.roTransaction(userSrv.get(EntityName(authContext.userId))(_).richUser(authContext).getOrFail("User"))
          _           <- if (user.locked) Failure(AuthorizationError("Your account is locked")) else Success(())
        } yield authSrv.setSessionUser(authContext)(Results.Ok(user.toJson))
      }
}
