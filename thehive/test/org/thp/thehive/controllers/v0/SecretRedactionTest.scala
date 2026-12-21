package org.thp.thehive.controllers.v0

import org.specs2.mutable.Specification
import play.api.libs.json.{JsNull, JsString, Json}

class SecretRedactionTest extends Specification {
  "Secret redaction (TH4-008)" should {
    "mask secret keys at any depth and keep the rest" in {
      val in = Json.obj(
        "url"   -> "https://hook",
        "auth"  -> Json.obj("type" -> "bearer", "key" -> "t"),
        "list"  -> Json.arr(Json.obj("password" -> "p", "name" -> "n")),
        "apiKey" -> "k",
        "proxy" -> Json.obj("host" -> "h", "password" -> "p"),
        "token" -> JsNull,
        "tags"  -> Json.obj("freeTagColour" -> "#fff")
      )
      val out = SecretRedaction.redact(in)
      (out \ "url").as[String] must beEqualTo("https://hook")
      (out \ "auth").get must beEqualTo(SecretRedaction.mask)
      (out \ "list" \ 0 \ "password").get must beEqualTo(SecretRedaction.mask)
      (out \ "list" \ 0 \ "name").as[String] must beEqualTo("n")
      (out \ "apiKey").get must beEqualTo(SecretRedaction.mask)
      (out \ "proxy" \ "host").as[String] must beEqualTo("h")
      (out \ "proxy" \ "password").get must beEqualTo(SecretRedaction.mask)
      (out \ "token").get must beEqualTo(JsNull)
      (out \ "tags" \ "freeTagColour").as[String] must beEqualTo("#fff")
    }

    "mask an item whose own name is a secret" in {
      SecretRedaction.redactItem("misp.apiKey", JsString("k")) must beEqualTo(SecretRedaction.mask)
      SecretRedaction.redactItem("ui.hideEmptyCaseButton", JsString("x")) must beEqualTo(JsString("x"))
    }
  }
}
