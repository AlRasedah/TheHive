package org.thp.thehive.connector.wazuh.services

import org.specs2.mutable.Specification
import org.thp.client.ProxyWSConfig
import play.api.libs.json.{JsObject, Json}
import play.api.libs.ws.ahc.AhcWSClientConfig

import scala.io.Source

class WcsNormaliserTest extends Specification {
  val server: WazuhServerConfig = WazuhServerConfig(
    "wazuh-prod",
    "https://wazuh:55000",
    "soar",
    "secret",
    Some("https://dashboard"),
    WazuhServerConfig.defaultAlertLinkTemplate,
    Seq("*"),
    Nil,
    ProxyWSConfig(AhcWSClientConfig(), None)
  )
  def resource(name: String): JsObject = Json.parse(Source.fromResource(name).mkString).as[JsObject]
  val finding: JsObject                = resource("wazuh5-finding.json")
  val v4Alert: JsObject                = resource("sshd-bruteforce-alert.json")

  "Wazuh 5.0 finding normaliser" should {
    "leave a Wazuh 4.x alert unchanged" in {
      WcsNormaliser.isWcs(v4Alert) must beFalse
      WcsNormaliser.normalise(v4Alert) must beEqualTo(v4Alert)
    }

    "read the rule, its level word, the agent and the reference" in {
      val alert = WcsNormaliser.normalise(finding)
      (alert \ "id").as[String] must beEqualTo("f1b2c3d4-0001")
      (alert \ "rule" \ "id").as[String] must beEqualTo("3f6c1b2e-8a4d-4c1e-9b7a-0d2e5f6a7b8c")
      (alert \ "rule" \ "level").as[Int] must beEqualTo(12)
      (alert \ "rule" \ "description").as[String] must beEqualTo("Successful SSH login after repeated failures")
      (alert \ "agent" \ "id").as[String] must beEqualTo("8d3c2f10-6b5e-4a7c-9d21-3e4f5a6b7c8d")
      (alert \ "agent" \ "ip").as[String] must beEqualTo("10.0.0.21")
      (alert \ "manager" \ "name").as[String] must beEqualTo("wazuh-prod")
      (alert \ "rule" \ "mitre" \ "id").as[Seq[String]] must contain("T1110", "T1110.001", "T1078")
    }

    "map every level word, and a number" in {
      Seq("informational", "low", "medium", "high", "critical", "7").map(l => WcsNormaliser.level(Json.obj("wazuh" -> Json.obj("rule" -> Json.obj("level" -> l))))) must beEqualTo(
        Seq(3, 5, 8, 12, 15, 7)
      )
    }

    "give the same alert, tags and observables as a 4.x alert" in {
      val draft = WazuhAlertMapper.toAlert(WcsNormaliser.normalise(finding), server, WazuhAlertConfig.default).toOption.get
      draft.alert.sourceRef must beEqualTo("f1b2c3d4-0001")
      draft.alert.title must beEqualTo("Successful SSH login after repeated failures on web-01")
      draft.alert.severity must beEqualTo(3)
      draft.alert.date.getTime must beEqualTo(1797861792481L)
      draft.tags must contain(
        """wazuh:agent-id="8d3c2f10-6b5e-4a7c-9d21-3e4f5a6b7c8d"""",
        """wazuh:rule="3f6c1b2e-8a4d-4c1e-9b7a-0d2e5f6a7b8c"""",
        """wazuh:mitre="T1110""""
      )
      val observables = draft.observables.map(o => o.dataType -> o.data)
      observables must contain(
        ("ip", "203.0.113.45"),
        ("ip", "10.0.0.21"),
        ("hostname", "web-01"),
        ("other", "admin"),
        ("url", "http://bad.example.net/payload.sh"),
        ("hash", "aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44")
      )
    }

    "keep the original log inside its code block" in {
      val draft = WazuhAlertMapper.toAlert(WcsNormaliser.normalise(finding), server, WazuhAlertConfig.default).toOption.get
      draft.alert.description must contain("````\nAccepted password for admin")
    }

    "accept a finding without the OpenSearch wrapper" in {
      val bare = (finding \ "_source").as[JsObject]
      (WcsNormaliser.normalise(bare) \ "rule" \ "level").as[Int] must beEqualTo(12)
    }
  }
}
