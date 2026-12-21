package org.thp.thehive.controllers.v0

import org.thp.thehive.TestAppBuilder
import org.thp.thehive.services.TagSrv
import play.api.libs.json.{JsObject, Json}
import play.api.test.{FakeRequest, PlaySpecification}

class ConfigCtrlTest extends PlaySpecification with TestAppBuilder {

// TODO leave unused code ?
//
//    def getList = {
//      val request = FakeRequest("GET", "/api/config")
//        .withHeaders("user" -> "admin@thehive.local")
//      val result = configCtrl.list(request)
//
//      status(result) must equalTo(200).updateMessage(s => s"$s\n${contentAsString(result)}")
//
//      contentAsJson(result).as[List[JsObject]]
//    }

  s"config controller" should {
    "list configuration items" in testApp { app =>
      val request = FakeRequest("GET", "/api/config")
        .withHeaders("user" -> "admin@thehive.local")
      val result = app[ConfigCtrl].list(request)

      status(result) must equalTo(200).updateMessage(s => s"$s\n${contentAsString(result)}")

      contentAsJson(result).as[List[JsObject]] must not(beEmpty)
    }

    "set configuration item" in testApp { app =>
      app[TagSrv]
      val request = FakeRequest("PUT", "/api/config/tags.freeTagColour")
        .withHeaders("user" -> "admin@thehive.local")
        .withJsonBody(Json.parse("""{"value": "#00FF00"}"""))
      val result = app[ConfigCtrl].set("tags.freeTagColour")(request)

      status(result) must equalTo(204).updateMessage(s => s"$s\n${contentAsString(result)}")

      app[TagSrv].freeTagColour must beEqualTo("#00FF00")
    }

    "refuse a user's own notification setting (TH4-001)" in testApp { app =>
      val body = Json.parse("""{"value": [{"delegate": false, "trigger": {"name": "AnyEvent"}, "notifier": {"name": "AppendToFile", "file": "/tmp/x"}}]}""")
      Seq("notification", "Notification", " notification", "notification.x").foreach { path =>
        val request = FakeRequest("PUT", s"/api/config/user/$path")
          .withHeaders("user" -> "certuser@thehive.local")
          .withJsonBody(body)
        val result = app[ConfigCtrl].userSet(path)(request)
        status(result) must equalTo(403).updateMessage(s => s"$path: $s\n${contentAsString(result)}")
      }
      ok
    }

    "still set other user settings" in testApp { app =>
      val request = FakeRequest("PUT", "/api/config/user/organisation")
        .withHeaders("user" -> "certuser@thehive.local")
        .withJsonBody(Json.parse("""{"value": "cert"}"""))
      val result = app[ConfigCtrl].userSet("organisation")(request)
      status(result) must equalTo(200).updateMessage(s => s"$s\n${contentAsString(result)}")
    }
// TODO leave unused tests ?
//
//      "get user specific configuration" in testApp { app =>
//        val request = FakeRequest("GET", "/api/config/user/organisation")
//          .withHeaders("user" -> "admin@thehive.local")
//        val result = app[ConfigCtrl].userGet("organisation")(request)
//
//        status(result) must equalTo(200).updateMessage(s => s"$s\n${contentAsString(result)}")
//        (contentAsJson(result).as[JsObject] \ "value").as[String] shouldEqual "admin"
//      }
//
//      "set user specific configuration" in {
//        val request = FakeRequest("PUT", "/api/config/user/organisation")
//          .withHeaders("user" -> "admin@thehive.local")
//          .withJsonBody(Json.parse("""{"value": "default"}"""))
//        val result = app[ConfigCtrl].userSet("organisation")(request)
//
//        status(result) must equalTo(200).updateMessage(s => s"$s\n${contentAsString(result)}")
//        (contentAsJson(result).as[JsObject] \ "value").as[String] shouldEqual "default"
//      }
  }
}
