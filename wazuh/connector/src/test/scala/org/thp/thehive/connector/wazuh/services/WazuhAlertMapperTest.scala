package org.thp.thehive.connector.wazuh.services

import org.specs2.mutable.Specification
import org.thp.client.ProxyWSConfig
import play.api.libs.json.{JsObject, Json}
import play.api.libs.ws.ahc.AhcWSClientConfig

import scala.io.Source

class WazuhAlertMapperTest extends Specification {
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
  val raw: JsObject = Json.parse(Source.fromResource("sshd-bruteforce-alert.json").mkString).as[JsObject]

  "Wazuh alert mapper" should {
    "build an alert with source, reference, severity and date" in {
      val draft = WazuhAlertMapper.toAlert(raw, server, WazuhAlertConfig.default).toOption.get
      draft.alert.`type`       must beEqualTo("wazuh")
      draft.alert.source       must beEqualTo("wazuh-prod")
      draft.alert.sourceRef    must beEqualTo("1765520142.2234567")
      draft.alert.title        must beEqualTo("sshd: brute force trying to get access to the system. Authentication failed. on web-01")
      draft.alert.severity     must beEqualTo(2)
      draft.alert.date.getTime must beEqualTo(1797056142381L)
      draft.alert.externalLink must beSome(contain("https://dashboard/app/threat-hunting"))
      draft.alert.description  must contain("5763 (level 10)")
      draft.alert.description  must contain("T1110 Brute Force")
    }

    "carry what the active response needs in tags" in {
      val draft = WazuhAlertMapper.toAlert(raw, server, WazuhAlertConfig.default).toOption.get
      draft.tags must contain(
        "wazuh",
        """wazuh:agent-id="004"""",
        """wazuh:server="wazuh-prod"""",
        """wazuh:rule="5763"""",
        """wazuh:mitre="T1110""""
      )
      WazuhAlertMapper.tagValues(draft.tags.toSeq, "wazuh:agent-id") must beEqualTo(Seq("004"))
    }

    "extract observables" in {
      val observables = WazuhAlertMapper.observables(raw).map(o => o.dataType -> o.data)
      observables                                                               must contain(("ip", "203.0.113.45"), ("ip", "10.20.0.14"), ("hostname", "web-01"), ("other", "admin"))
      WazuhAlertMapper.observables(raw).find(_.data == "203.0.113.45").get.tags must contain("wazuh:src")
    }

    "map rule levels to severities" in {
      val config = WazuhAlertConfig.default
      (config.severity(3), config.severity(7), config.severity(12), config.severity(15)) must beEqualTo((1, 2, 3, 4))
    }

    "read rule levels that the server parsed as decimals" in {
      val decimal = raw.deepMerge(Json.obj("rule" -> Json.obj("level" -> BigDecimal("14.0"))))
      WazuhAlertMapper.level(decimal)                                                       must beEqualTo(14)
      WazuhAlertMapper.toAlert(decimal, server, WazuhAlertConfig.default).toOption.get.tags must contain("""wazuh:level="14"""")
    }

    "refuse alerts below the minimum level or without id" in {
      WazuhAlertMapper.toAlert(raw, server, WazuhAlertConfig.default.copy(minimumLevel = 12)) must beLeft
      WazuhAlertMapper.toAlert(raw - "id", server, WazuhAlertConfig.default)                  must beLeft
    }

    "extract Sysmon hashes and ignore invalid IPs" in {
      val sysmon = Json.obj(
        "id"   -> "1.2",
        "rule" -> Json.obj("id" -> "92052", "level" -> 12),
        "data" -> Json.obj(
          "dstip" -> "not-an-ip",
          "win" -> Json.obj(
            "eventdata" -> Json.obj(
              "hashes" -> "SHA1=A94A8FE5CCB19BA61C4C0873D391E987982FBBD3,MD5=098F6BCD4621D373CADE4E832627B4F6",
              "image"  -> "C:\\Windows\\Temp\\evil.exe"
            )
          )
        )
      )
      val observables = WazuhAlertMapper.observables(sysmon)
      observables
        .map(_.data)                         must contain("a94a8fe5ccb19ba61c4c0873d391e987982fbbd3", "098f6bcd4621d373cade4e832627b4f6", "C:\\Windows\\Temp\\evil.exe")
      observables.exists(_.dataType == "ip") must beFalse
    }

    "read commands with defaults" in {
      val command = Json.obj("name" -> "firewall-drop", "parameter" -> "srcip").as[ActiveResponseCommand]
      command.command must beEqualTo("!firewall-drop")
      command.label   must beEqualTo("firewall-drop")
      Json.obj("name" -> "restart", "parameter" -> "none").as[ActiveResponseCommand].parameter must beNone
    }

    "keep a log line with backticks inside its code block (TH4-016)" in {
      val block = WazuhAlertMapper.codeBlock("a ``` b\n```\n# title\n````` c", "")
      block must startWith("``````\n")
      block must endWith("\n``````\n")
      WazuhAlertMapper.codeBlock("plain", "json") must beEqualTo("```json\nplain\n```\n")
    }
  }
}
