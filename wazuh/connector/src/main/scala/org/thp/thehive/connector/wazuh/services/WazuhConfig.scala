package org.thp.thehive.connector.wazuh.services

import org.thp.client.ProxyWSConfig
import play.api.libs.json._
import play.api.libs.ws.ahc.AhcWSClientConfig

/**
  * Connection to one Wazuh server (manager) API.
  *
  * @param name                         unique name of the server, used as alert source and in the UI
  * @param url                          base URL of the Wazuh server API, e.g. https://wazuh-manager:55000
  * @param username                     Wazuh API user (needs agent:read, active-response:command and manager:read_config)
  * @param password                     password of the Wazuh API user
  * @param dashboardUrl                 optional base URL of the Wazuh dashboard, used to build links back to the alert
  * @param alertLinkTemplate            link to an alert in the dashboard; {dashboard}, {id}, {agentId} and {ruleId} are replaced
  * @param includedTheHiveOrganisations SOAR organisations allowed to use this server ("*" for all)
  * @param excludedTheHiveOrganisations SOAR organisations not allowed to use this server
  * @param wsConfig                     HTTP client configuration (TLS trust, proxy)
  */
case class WazuhServerConfig(
    name: String,
    url: String,
    username: String,
    password: String,
    dashboardUrl: Option[String],
    alertLinkTemplate: String,
    includedTheHiveOrganisations: Seq[String],
    excludedTheHiveOrganisations: Seq[String],
    wsConfig: ProxyWSConfig
) {
  def isAvailableFor(organisation: String): Boolean =
    (includedTheHiveOrganisations.contains("*") || includedTheHiveOrganisations.contains(organisation)) &&
      !excludedTheHiveOrganisations.contains(organisation)
}

object WazuhServerConfig {
  val defaultAlertLinkTemplate: String =
    "{dashboard}/app/threat-hunting#/overview/?tabView=events&_q=(query:(language:kuery,query:'id:\"{id}\"'))"

  implicit val reads: Reads[WazuhServerConfig] = Reads[WazuhServerConfig] { json =>
    for {
      name         <- (json \ "name").validate[String]
      url          <- (json \ "url").validate[String]
      username     <- (json \ "username").validate[String]
      password     <- (json \ "password").validate[String]
      dashboardUrl <- (json \ "dashboardUrl").validateOpt[String]
      linkTemplate <- (json \ "alertLinkTemplate").validateOpt[String]
      included     <- (json \ "includedTheHiveOrganisations").validateOpt[Seq[String]]
      excluded     <- (json \ "excludedTheHiveOrganisations").validateOpt[Seq[String]]
      wsConfig     <- (json \ "wsConfig").validateOpt[ProxyWSConfig]
    } yield WazuhServerConfig(
      name,
      url.replaceFirst("/*$", ""),
      username,
      password,
      dashboardUrl.map(_.replaceFirst("/*$", "")),
      linkTemplate.getOrElse(defaultAlertLinkTemplate),
      included.getOrElse(Seq("*")),
      excluded.getOrElse(Nil),
      wsConfig.getOrElse(ProxyWSConfig(AhcWSClientConfig(), None))
    )
  }

  // The password is never written back (configuration is exposed in the admin API)
  implicit val writes: Writes[WazuhServerConfig] = Writes[WazuhServerConfig] { c =>
    Json.obj(
      "name"                         -> c.name,
      "url"                          -> c.url,
      "username"                     -> c.username,
      "password"                     -> "********",
      "dashboardUrl"                 -> c.dashboardUrl,
      "alertLinkTemplate"            -> c.alertLinkTemplate,
      "includedTheHiveOrganisations" -> c.includedTheHiveOrganisations,
      "excludedTheHiveOrganisations" -> c.excludedTheHiveOrganisations,
      "wsConfig"                     -> c.wsConfig
    )
  }
}

/**
  * An active response command that analysts can run from the SOAR.
  *
  * @param name        identifier used by the SOAR (unique)
  * @param label       human readable name
  * @param command     command sent to the Wazuh API. A leading "!" runs the script of that name in the agent
  *                    active-response/bin directory; without it, the command must be defined in the manager ossec.conf
  * @param parameter   alert field the script reads (srcip, dstuser, ...) or none
  * @param description help text shown in the UI
  * @param platforms   agent platforms the command applies to (empty means all)
  * @param arguments   extra arguments always sent to the script
  */
case class ActiveResponseCommand(
    name: String,
    label: String,
    command: String,
    parameter: Option[String],
    description: Option[String],
    platforms: Seq[String],
    arguments: Seq[String]
)

object ActiveResponseCommand {
  implicit val reads: Reads[ActiveResponseCommand] = Reads[ActiveResponseCommand] { json =>
    for {
      name        <- (json \ "name").validate[String]
      label       <- (json \ "label").validateOpt[String]
      command     <- (json \ "command").validateOpt[String]
      parameter   <- (json \ "parameter").validateOpt[String]
      description <- (json \ "description").validateOpt[String]
      platforms   <- (json \ "platforms").validateOpt[Seq[String]]
      arguments   <- (json \ "arguments").validateOpt[Seq[String]]
    } yield ActiveResponseCommand(
      name,
      label.getOrElse(name),
      command.getOrElse(s"!$name"),
      parameter.filterNot(p => p.isEmpty || p == "none"),
      description,
      platforms.getOrElse(Nil),
      arguments.getOrElse(Nil)
    )
  }
  implicit val writes: OWrites[ActiveResponseCommand] = Json.writes[ActiveResponseCommand]
}

/**
  * How a Wazuh alert is turned into a SOAR alert.
  *
  * Wazuh rule levels go from 0 to 15. A level greater or equal to the threshold gives the severity.
  * Alerts below minimumLevel are refused; alerts at or above autoCaseLevel are turned into a case at once.
  */
case class WazuhAlertConfig(
    mediumLevel: Int,
    highLevel: Int,
    criticalLevel: Int,
    minimumLevel: Int,
    tags: Seq[String],
    tlp: Int,
    pap: Int,
    caseTemplate: Option[String],
    autoCaseLevel: Option[Int]
) {
  def severity(level: Int): Int =
    if (level >= criticalLevel) 4
    else if (level >= highLevel) 3
    else if (level >= mediumLevel) 2
    else 1
}

object WazuhAlertConfig {
  val default: WazuhAlertConfig = WazuhAlertConfig(7, 12, 15, 0, Seq("wazuh"), 2, 2, None, None)

  implicit val reads: Reads[WazuhAlertConfig] = Reads[WazuhAlertConfig] { json =>
    for {
      medium       <- (json \ "severity" \ "medium").validateOpt[Int]
      high         <- (json \ "severity" \ "high").validateOpt[Int]
      critical     <- (json \ "severity" \ "critical").validateOpt[Int]
      minimum      <- (json \ "minimumLevel").validateOpt[Int]
      tags         <- (json \ "tags").validateOpt[Seq[String]]
      tlp          <- (json \ "tlp").validateOpt[Int]
      pap          <- (json \ "pap").validateOpt[Int]
      caseTemplate <- (json \ "caseTemplate").validateOpt[String]
      autoCase     <- (json \ "autoCaseLevel").validateOpt[Int]
    } yield WazuhAlertConfig(
      medium.getOrElse(default.mediumLevel),
      high.getOrElse(default.highLevel),
      critical.getOrElse(default.criticalLevel),
      minimum.getOrElse(default.minimumLevel),
      tags.getOrElse(default.tags),
      tlp.getOrElse(default.tlp),
      pap.getOrElse(default.pap),
      caseTemplate.filter(_.nonEmpty),
      autoCase.filter(_ > 0)
    )
  }
  implicit val writes: Writes[WazuhAlertConfig] = Writes[WazuhAlertConfig] { c =>
    Json.obj(
      "severity"      -> Json.obj("medium" -> c.mediumLevel, "high" -> c.highLevel, "critical" -> c.criticalLevel),
      "minimumLevel"  -> c.minimumLevel,
      "tags"          -> c.tags,
      "tlp"           -> c.tlp,
      "pap"           -> c.pap,
      "caseTemplate"  -> c.caseTemplate,
      "autoCaseLevel" -> c.autoCaseLevel
    )
  }
}
