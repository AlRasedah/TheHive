package org.thp.thehive.controllers.v0

import org.thp.scalligraph.{AppBuilder, ScalligraphApplicationLoader}
import org.thp.thehive.models.HealthStatus
import org.thp.thehive.services.Connector
import org.thp.thehive.{TestAppBuilder, TheHiveModule}
import play.api.libs.json.{JsNull, JsObject, Json}
import play.api.mvc.AbstractController
import play.api.test.{FakeRequest, PlaySpecification}
import play.api.{Configuration, Environment}

class StatusCtrlTest extends PlaySpecification with TestAppBuilder {
  val config: Configuration = Configuration.load(Environment.simple())

  val fakeCortexConnector: Connector = new Connector {
    override val name: String = "cortex"
    override def status: JsObject =
      Json.obj(
        "enabled" -> true,
        "status"  -> "OK",
        "servers" -> Json.arr(
          Json.obj(
            "name"    -> "interne",
            "version" -> "2.x.x",
            "status"  -> "OK"
          )
        )
      )

    override def health: HealthStatus.Value = HealthStatus.Warning
  }

  override def appConfigure: AppBuilder = super.appConfigure.multiBindInstance[Connector](fakeCortexConnector)

  "status controller" should {

    "return proper status" in testApp { app =>
      val request = FakeRequest("GET", s"/api/v0/status")
        .withHeaders("user" -> "certuser@thehive.local")
      val result = app[StatusCtrl].get()(request)

      status(result) shouldEqual 200

      val resultJson = contentAsJson(result)
      val expectedJson = Json.obj(
        "versions" -> Json.obj(
          "Scalligraph" -> getVersion(classOf[ScalligraphApplicationLoader]),
          "TheHive"     -> getVersion(classOf[TheHiveModule]),
          "Play"        -> getVersion(classOf[AbstractController])
        ),
        "connectors" -> Json.obj(
          "cortex" -> Json.obj(
            "enabled" -> true,
            "status"  -> "Ok",
            "servers" -> Json.arr(
              Json.obj(
                "name"    -> "interne",
                "version" -> "2.x.x",
                "status"  -> "OK"
              )
            ),
            "status" -> "OK"
          )
        ),
        "config" -> Json.obj(
          "protectDownloadsWith" -> config.get[String]("datastore.attachment.password"),
          "authType"             -> Seq("local", "key", "header"),
          "capabilities"         -> Seq("changePassword", "setPassword", "authByKey"),
          "ssoAutoLogin"         -> config.get[Boolean]("user.autoCreateOnSso"),
          "pollingDuration"      -> 1000,
          "freeTagDefaultColour" -> "#c37331"
        ),
        "schemaStatus" -> Json.arr(
          Json.obj("name" -> "thehive", "currentVersion" -> 99, "expectedVersion" -> 99, "error" -> JsNull)
        )
      )

      resultJson shouldEqual expectedJson
    }

    "give a caller who is not signed in only what the login page needs (TH4-006)" in testApp { app =>
      val result = app[StatusCtrl].get()(FakeRequest("GET", "/api/v0/status"))
      status(result) shouldEqual 200
      val json = contentAsJson(result)
      (json \ "versions").as[JsObject] must beEqualTo(JsObject.empty)
      (json \ "connectors").as[JsObject] must beEqualTo(JsObject.empty)
      (json \ "schemaStatus").as[Seq[JsObject]] must beEmpty
      (json \ "config").as[JsObject].keys must beEqualTo(
        Set("authType", "capabilities", "ssoAutoLogin", "pollingDuration", "freeTagDefaultColour")
      )
      contentAsString(result) must not(contain(config.get[String]("datastore.attachment.password")))
    }

    "keep Akka cluster addresses for platform administrators (TH4-006)" in testApp { app =>
      def v1(headers: (String, String)*) =
        contentAsJson(app[org.thp.thehive.controllers.v1.StatusCtrl].get(FakeRequest("GET", "/api/v1/status").withHeaders(headers: _*)))
      (v1() \ "cluster").toOption must beNone
      (v1() \ "config" \ "protectDownloadsWith").toOption must beNone
      (v1("user" -> "certuser@thehive.local") \ "cluster").toOption must beNone
      (v1("user" -> "certuser@thehive.local") \ "config" \ "protectDownloadsWith").toOption must beSome
      (v1("user" -> "admin@thehive.local") \ "cluster").toOption must beSome
    }

    "be healthy" in testApp { app =>
      val request = FakeRequest("GET", s"/api/v0/health")
        .withHeaders("user" -> "certuser@thehive.local")
      val result = app[StatusCtrl].health(request)

      status(result) shouldEqual 200
      contentAsString(result) shouldEqual "Warning"
    }
  }

  private def getVersion(c: Class[_]) = Option(c.getPackage.getImplementationVersion).getOrElse("SNAPSHOT")
}
