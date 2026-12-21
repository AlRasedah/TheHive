package org.thp.thehive.services

import org.thp.scalligraph.EntityName
import org.thp.scalligraph.models.Database
import org.thp.thehive.TestAppBuilder
import play.api.Configuration
import play.api.libs.json.Json
import play.api.test.{FakeRequest, PlaySpecification}

class LocalPasswordAuthSrvTest extends PlaySpecification with TestAppBuilder {
  "localPasswordAuth service" should {
    "be able to verify passwords" in testApp { app =>
      app[Database].roTransaction { implicit graph =>
        val certuser             = app[UserSrv].getOrFail(EntityName("certuser@thehive.local")).get
        val localPasswordAuthSrv = app[LocalPasswordAuthProvider].apply(app[Configuration]).get.asInstanceOf[LocalPasswordAuthSrv]
        val request = FakeRequest("POST", "/api/v0/login")
          .withJsonBody(
            Json.parse("""{"user": "certuser@thehive.local", "password": "my-secret-password"}""")
          )

        localPasswordAuthSrv.authenticate(certuser.login, "my-secret-password", None, None)(request) must beSuccessfulTry
      }
    }

    "lock an account after 5 wrong passwords by default (TH4-007)" in testApp { app =>
      val srv     = app[LocalPasswordAuthProvider].apply(Configuration.empty).get.asInstanceOf[LocalPasswordAuthSrv]
      val request = FakeRequest("POST", "/api/v0/login")
      (1 to 5).foreach(_ => srv.authenticate("certuser@thehive.local", "wrong", None, None)(request) must beFailedTry)
      srv.authenticate("certuser@thehive.local", "my-secret-password", None, None)(request) must beFailedTry
    }

    "allow turning the lockout off with maxAttempts = 0" in testApp { app =>
      val srv     = app[LocalPasswordAuthProvider].apply(Configuration("maxAttempts" -> 0)).get.asInstanceOf[LocalPasswordAuthSrv]
      val request = FakeRequest("POST", "/api/v0/login")
      (1 to 6).foreach(_ => srv.authenticate("certuser@thehive.local", "wrong", None, None)(request) must beFailedTry)
      srv.authenticate("certuser@thehive.local", "my-secret-password", None, None)(request) must beSuccessfulTry
    }

    "refuse a locked account without checking its password (TH4-007)" in testApp { app =>
      import org.thp.scalligraph.traversal.TraversalOps._
      import org.thp.thehive.services.UserOps._
      app[Database].tryTransaction { implicit graph =>
        app[UserSrv].get(EntityName("certuser@thehive.local")).update(_.locked, true).getOrFail("User")
      }
      val srv     = app[LocalPasswordAuthProvider].apply(Configuration.empty).get.asInstanceOf[LocalPasswordAuthSrv]
      val request = FakeRequest("POST", "/api/v0/login")
      srv.authenticate("certuser@thehive.local", "my-secret-password", None, None)(request) must beFailedTry
      // A locked account's wrong passwords are not counted either: nothing reached the password check.
      app[Database].roTransaction(implicit graph => app[UserSrv].getOrFail(EntityName("certuser@thehive.local")).get.failedAttempts) must beNone
    }
  }
}
