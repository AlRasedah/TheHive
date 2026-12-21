package org.thp.thehive.controllers.dav

import org.thp.scalligraph.auth.AuthContext
import org.thp.scalligraph.models.{Database, DummyUserSrv}
import org.thp.thehive.TestAppBuilder
import play.api.test.{FakeRequest, PlaySpecification}

/** TH4-003: TheHiveFS (/fs) paths below /cases go through the caller's organisation.
  * Case #2 carries observable "helloworld" and its attachment, shared with cert and soc, not pug.
  */
class VFSTest extends PlaySpecification with TestAppBuilder {
  val helloId = "a4bf1f6be616bf6a0de2ff6264de43a64bb768d38c783ec2bc74b5d4dcf5f889"

  def as(user: String, org: String): AuthContext = DummyUserSrv(userId = user, organisation = org).authContext

  "TheHiveFS" should {
    "give a case's attachments to an organisation that shares the case" in testApp { app =>
      app[Database].roTransaction { implicit graph =>
        implicit val ac: AuthContext = as("certuser@thehive.local", "cert")
        app[VFS].get(List("cases", "2")) must not(beEmpty)
        app[VFS].get(List("cases", "2", "observables", helloId)) must not(beEmpty)
        app[VFS].list(List("cases", "2")) must not(beEmpty)
        app[VFS].list(List("cases", "2", "observables")).collect { case a: AttachmentResource => a.attachment.attachmentId } must contain(helloId)
      }
    }

    "hide another organisation's case, its listing and its attachments" in testApp { app =>
      app[Database].roTransaction { implicit graph =>
        implicit val ac: AuthContext = as("puguser@thehive.local", "pug")
        app[VFS].get(List("cases", "2")) must beEmpty
        app[VFS].get(List("cases", "2", "observables", helloId)) must beEmpty
        app[VFS].list(List("cases", "2")) must beEmpty
        app[VFS].list(List("cases", "2", "observables")) must beEmpty
        app[VFS].list(List("cases", "2", "tasks")) must beEmpty
      }
    }

    "resolve a case number that is not a number to nothing" in testApp { app =>
      app[Database].roTransaction { implicit graph =>
        implicit val ac: AuthContext = as("certuser@thehive.local", "cert")
        app[VFS].get(List("cases", "two")) must beEmpty
        app[VFS].get(List("cases", "2x", "observables", helloId)) must beEmpty
      }
    }

    "not serve an attachment through a case it does not belong to" in testApp { app =>
      app[Database].roTransaction { implicit graph =>
        implicit val ac: AuthContext = as("certuser@thehive.local", "cert")
        app[VFS].get(List("cases", "1", "observables", helloId)) must beEmpty
      }
    }

    "refuse the download to another organisation" in testApp { app =>
      val request = FakeRequest("GET", s"/fs/cases/2/observables/$helloId").withHeaders("user" -> "puguser@thehive.local")
      val result  = app[Router].downloadFile("2", "observables", helloId)(request)
      status(result) must beOneOf(403, 404)
    }
  }
}
