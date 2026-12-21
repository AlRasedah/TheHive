package org.thp.thehive.services

import org.thp.scalligraph.models.Database
import org.thp.thehive.TestAppBuilder
import play.api.Configuration
import play.api.libs.json.Json
import play.api.test.PlaySpecification

/** TH4-007: users created on single sign-on are no longer platform administrators by default. */
class LocalUserSrvSsoTest extends PlaySpecification with TestAppBuilder {
  def srv(app: org.thp.scalligraph.AppBuilder, conf: (String, Any)*): LocalUserSrv =
    new LocalUserSrv(
      app[Database],
      app[UserSrv],
      app[OrganisationSrv],
      app[ProfileSrv],
      Configuration(conf: _*).withFallback(app[Configuration])
    )

  "Single sign-on user creation" should {
    "not create a user the identity provider gives no organisation" in testApp { app =>
      srv(app, "user.autoCreateOnSso" -> true).createUser("new1@corp", Json.obj()) must beFailedTry
    }

    "give a read-only profile when the identity provider names only the organisation" in testApp { app =>
      val user = srv(app, "user.autoCreateOnSso" -> true).createUser("new2@corp", Json.obj("organisation" -> "cert"))
      user must beSuccessfulTry
      app[Database].roTransaction { implicit graph =>
        import org.thp.scalligraph.traversal.TraversalOps._
        import org.thp.thehive.services.UserOps._
        app[UserSrv].get(org.thp.scalligraph.EntityName("new2@corp")).profile(org.thp.scalligraph.EntityName("cert")).value(_.name).toSeq
      } must contain("read-only")
    }

    "still refuse when auto-creation is off" in testApp { app =>
      srv(app).createUser("new3@corp", Json.obj("organisation" -> "cert", "profile" -> "analyst")) must beFailedTry
    }
  }
}
