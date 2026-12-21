package org.thp.thehive.connector.wazuh.services

import org.thp.client.ProxyWSConfig
import org.thp.scalligraph.BadRequestError
import play.api.libs.json._
import play.api.libs.ws.ahc.AhcWSClientConfig

import scala.util.{Failure, Success, Try}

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
  * @param allowedArguments patterns (whole-argument regular expressions) of the arguments an analyst may add;
  *                    empty means none (TH4-015)
  */
case class ActiveResponseCommand(
    name: String,
    label: String,
    command: String,
    parameter: Option[String],
    description: Option[String],
    platforms: Seq[String],
    arguments: Seq[String],
    allowedArguments: Seq[String] = Nil
)

/**
  * TH4-015: what may reach the Wazuh API, and through it the active response script on the agent.
  * Wazuh hands the command name, the arguments and the alert to the script; scripts that build a shell
  * line or an option list from them must not get a path, a shell character or a leading dash.
  */
object ActiveResponseInput {
  /** A script name (with "!") or an ossec.conf command: no path, no "..", no leading dot or dash. */
  val commandPattern: String = "^!?[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
  /** The alert field the script reads, like srcip or dstuser. */
  val parameterPattern: String = "^[A-Za-z][A-Za-z0-9_.]{0,63}$"
  /** One argument: no whitespace, no quote and no shell character. */
  val argumentPattern: String = "^[A-Za-z0-9_.:/=@+,%-]{1,256}$"
  /** An account name: a domain and backslash, user@domain, machine$ and spaces are allowed, a leading dash or space is not. */
  val userPattern: String = """^[A-Za-z0-9._@$\\][A-Za-z0-9._@$\\ -]{0,127}$"""
  /** Any other parameter value. */
  val valuePattern: String = "^[A-Za-z0-9_.:/=@+,%][A-Za-z0-9_.:/=@+,%-]{0,255}$"
  val maxArguments: Int    = 16
  /** TH4-016: Wazuh 4 agent IDs (001, 1234) and the UUIDs that identify agents from Wazuh 5.0. */
  val agentIdPattern: String = "^([0-9]{3,8}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$"

  def validAgentId(agentId: String): Boolean = agentId.matches(agentIdPattern)

  def validCommand(command: String): Boolean     = command.matches(commandPattern) && !command.contains("..")
  def validParameter(parameter: String): Boolean = parameter.matches(parameterPattern)
  def validArgument(argument: String): Boolean   = argument.matches(argumentPattern)

  /** A catalog command, or, when allowed, a custom one with a valid name. */
  def findCommand(catalog: Seq[ActiveResponseCommand], allowCustomCommand: Boolean, name: String): Try[ActiveResponseCommand] =
    catalog.find(_.name == name) match {
      case Some(c)                                           => Success(c)
      case None if allowCustomCommand && validCommand(name) => Success(ActiveResponseCommand(name, name, name, None, None, Nil, Nil))
      case None if allowCustomCommand =>
        Failure(BadRequestError(s"$name is not a script name (letters, digits, . _ -, optional leading !)"))
      case None => Failure(BadRequestError(s"Active response command $name is not in the catalog"))
    }

  /** The value the script reads: an IP address, an account name or a plain token, never an option. */
  def checkValue(command: ActiveResponseCommand, value: Option[String]): Try[Option[(String, String)]] =
    command.parameter match {
      case None => Success(None)
      case Some(parameter) =>
        value match {
          case None => Failure(BadRequestError(s"Command ${command.name} needs a value for $parameter"))
          case Some(v) if parameter.endsWith("ip") && !WazuhAlertMapper.isIp(v) =>
            Failure(BadRequestError(s"$v is not a valid IP address"))
          case Some(v) if parameter.endsWith("user") && !v.matches(userPattern) =>
            Failure(BadRequestError(s"$v is not a valid user name"))
          case Some(v) if !parameter.endsWith("ip") && !parameter.endsWith("user") && !v.matches(valuePattern) =>
            Failure(BadRequestError(s"The value for $parameter may not start with a dash or hold whitespace, quotes or shell characters"))
          case Some(v) => Success(Some(parameter -> v))
        }
    }

  /** Arguments from the request are sent only if the catalog entry allows each of them. */
  def checkArguments(command: ActiveResponseCommand, arguments: Seq[String]): Try[Seq[String]] =
    if (arguments.isEmpty) Success(Nil)
    else if (command.allowedArguments.isEmpty)
      Failure(BadRequestError(s"Command ${command.name} takes no arguments from the request"))
    else if (arguments.size > maxArguments)
      Failure(BadRequestError(s"At most $maxArguments arguments are allowed"))
    else {
      val patterns = command.allowedArguments.map(_.r.pattern)
      arguments.find(a => !validArgument(a) || !patterns.exists(_.matcher(a).matches())) match {
        case Some(a) => Failure(BadRequestError(s"Argument $a is not allowed for command ${command.name}"))
        case None    => Success(arguments)
      }
    }
}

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
      allowed     <- (json \ "allowedArguments").validateOpt[Seq[String]]
      commandLine = command.getOrElse(s"!$name")
      checked <- {
        val parameterName = parameter.filterNot(p => p.isEmpty || p == "none")
        if (!ActiveResponseInput.validCommand(commandLine))
          JsError(s"Active response $name: command $commandLine is not a script name (letters, digits, . _ -, optional leading !)")
        else if (parameterName.exists(p => !ActiveResponseInput.validParameter(p)))
          JsError(s"Active response $name: parameter ${parameterName.getOrElse("")} is not an alert field name")
        else if (arguments.getOrElse(Nil).exists(a => !ActiveResponseInput.validArgument(a)))
          JsError(s"Active response $name: arguments may not hold whitespace, quotes or shell characters")
        else
          allowed.getOrElse(Nil).find(p => Try(p.r).isFailure) match {
            case Some(p) => JsError(s"Active response $name: allowedArguments pattern $p is not a regular expression")
            case None    => JsSuccess(parameterName)
          }
      }
    } yield ActiveResponseCommand(
      name,
      label.getOrElse(name),
      commandLine,
      checked,
      description,
      platforms.getOrElse(Nil),
      arguments.getOrElse(Nil),
      allowed.getOrElse(Nil)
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
