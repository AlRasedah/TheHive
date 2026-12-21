package org.thp.thehive.connector.wazuh.services

import org.thp.thehive.models.Alert
import play.api.libs.json._

import java.text.SimpleDateFormat
import java.util.Date
import scala.util.Try

case class WazuhObservable(dataType: String, data: String, tags: Seq[String], message: Option[String])

case class WazuhAlertDraft(alert: Alert, tags: Set[String], observables: Seq[WazuhObservable])

/**
  * Turns a raw Wazuh alert (as written in alerts.json and sent by the integration script) into a SOAR alert.
  *
  * The tags carry what the SOAR needs to run an active response later: the Wazuh server, the agent and the rule.
  */
object WazuhAlertMapper {
  val alertType = "wazuh"

  object Tags {
    val server                                     = "wazuh:server"
    val agentId                                    = "wazuh:agent-id"
    val agent                                      = "wazuh:agent"
    val rule                                       = "wazuh:rule"
    val level                                      = "wazuh:level"
    val group                                      = "wazuh:group"
    val mitre                                      = "wazuh:mitre"
    val source                                     = "wazuh:src"
    val target                                     = "wazuh:dst"
    val agentIp                                    = "wazuh:agent-ip"
    val userTag                                    = "wazuh:user"
    val fileTag                                    = "wazuh:file"
    val ioc                                        = "wazuh:ioc"
    def apply(name: String, value: String): String = s"""$name="${value.replace("\"", "")}""""
  }

  private val TagValue = """([^=]+)="?([^"]*)"?""".r

  /** Extract the values of a structured tag (e.g. wazuh:agent-id="001") from a tag list. */
  def tagValues(tags: Seq[String], name: String): Seq[String] =
    tags.collect {
      case TagValue(n, v) if n == name && v.nonEmpty => v
    }.distinct

  private def str(json: JsValue, path: String*): Option[String] =
    path
      .foldLeft[JsLookupResult](JsDefined(json))(_ \ _)
      .toOption
      .flatMap {
        case JsString(s) => Some(s.trim)
        case JsNumber(n) => Some(if (n.isWhole) n.toBigInt.toString else n.bigDecimal.stripTrailingZeros.toPlainString)
        case _           => None
      }
      .filter(s => s.nonEmpty && s != "-" && s != "any" && s != "(none)")

  private def strings(json: JsValue, path: String*): Seq[String] =
    path.foldLeft[JsLookupResult](JsDefined(json))(_ \ _).asOpt[Seq[JsValue]].getOrElse(Nil).collect {
      case JsString(s) if s.trim.nonEmpty => s.trim
    }

  private val dateFormats = Seq("yyyy-MM-dd'T'HH:mm:ss.SSSZ", "yyyy-MM-dd'T'HH:mm:ss.SSSXXX", "yyyy-MM-dd'T'HH:mm:ssZ", "yyyy-MM-dd'T'HH:mm:ssXXX")

  def parseDate(value: String): Option[Date] =
    dateFormats.iterator.map(f => Try(new SimpleDateFormat(f).parse(value)).toOption).collectFirst { case Some(d) => d }

  private val ipv4 = """^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""".r
  def isIp(value: String): Boolean =
    value match {
      case ipv4(a, b, c, d) => Seq(a, b, c, d).forall(_.toInt <= 255)
      case v                => v.contains(':') && v.matches("^[0-9a-fA-F:.]+$")
    }

  /** Hashes from Sysmon style "SHA1=...,MD5=...,SHA256=...,IMPHASH=..." */
  private def sysmonHashes(value: String): Seq[String] =
    value
      .split(',')
      .toSeq
      .flatMap(_.split('=') match {
        case Array(_, hash) if hash.trim.matches("^[0-9a-fA-F]{32,128}$") => Some(hash.trim.toLowerCase)
        case _                                                            => None
      })

  def observables(raw: JsObject): Seq[WazuhObservable] = {
    val win = (raw \ "data" \ "win" \ "eventdata").asOpt[JsObject].getOrElse(JsObject.empty)
    val candidates: Seq[WazuhObservable] =
      Seq(
        str(raw, "data", "srcip").map(WazuhObservable("ip", _, Seq(Tags.source), Some("Source IP"))),
        str(win, "ipAddress").map(WazuhObservable("ip", _, Seq(Tags.source), Some("Source IP (Windows logon)"))),
        str(raw, "data", "dstip").map(WazuhObservable("ip", _, Seq(Tags.target), Some("Destination IP"))),
        str(win, "destinationIp").map(WazuhObservable("ip", _, Seq(Tags.target), Some("Destination IP (Sysmon)"))),
        str(raw, "agent", "ip").map(WazuhObservable("ip", _, Seq(Tags.agentIp), Some("Wazuh agent IP"))),
        str(raw, "agent", "name").map(WazuhObservable("hostname", _, Seq(Tags.agent), Some("Wazuh agent"))),
        str(raw, "data", "srcuser").map(WazuhObservable("other", _, Seq(Tags.userTag, Tags.source), Some("Source user"))),
        str(raw, "data", "dstuser").map(WazuhObservable("other", _, Seq(Tags.userTag, Tags.target), Some("Target user"))),
        str(win, "targetUserName").map(WazuhObservable("other", _, Seq(Tags.userTag, Tags.target), Some("Target user (Windows)"))),
        str(raw, "data", "url").map(WazuhObservable("url", _, Nil, Some("URL"))),
        str(win, "queryName").map(WazuhObservable("fqdn", _, Nil, Some("DNS query (Sysmon)"))),
        str(win, "image").map(WazuhObservable("filename", _, Seq(Tags.fileTag), Some("Process image"))),
        str(raw, "syscheck", "path").map(WazuhObservable("filename", _, Seq(Tags.fileTag), Some("File integrity monitoring"))),
        str(raw, "syscheck", "md5_after").map(WazuhObservable("hash", _, Seq(Tags.fileTag), Some("MD5 after change"))),
        str(raw, "syscheck", "sha1_after").map(WazuhObservable("hash", _, Seq(Tags.fileTag), Some("SHA1 after change"))),
        str(raw, "syscheck", "sha256_after").map(WazuhObservable("hash", _, Seq(Tags.fileTag), Some("SHA256 after change"))),
        str(raw, "data", "virustotal", "source", "sha1").map(WazuhObservable("hash", _, Seq(Tags.ioc), Some("VirusTotal positive"))),
        str(raw, "data", "virustotal", "source", "file").map(WazuhObservable("filename", _, Seq(Tags.ioc), Some("VirusTotal positive")))
      ).flatten ++
        str(win, "hashes").toSeq.flatMap(sysmonHashes).map(WazuhObservable("hash", _, Seq(Tags.fileTag), Some("Process hash (Sysmon)")))

    candidates
      .filter(o => o.dataType != "ip" || isIp(o.data))
      .groupBy(o => o.dataType -> o.data.toLowerCase)
      .values
      .map(sameData => sameData.head.copy(tags = sameData.flatMap(_.tags).distinct))
      .toSeq
      .sortBy(o => (o.dataType, o.data))
  }

  private def markdownTable(rows: Seq[(String, Option[String])]): String =
    rows
      .collect { case (k, Some(v)) => s"| **$k** | ${v.replace("|", "\\|").replace("\n", " ")} |" }
      .mkString("| | |\n|---|---|\n", "\n", "\n")

  /** TH4-016: a fenced code block whose fence is longer than any run of backticks in the content,
    * so that a log line cannot close it and have the rest rendered as Markdown (CommonMark: a
    * closing fence must be at least as long as the opening one).
    */
  def codeBlock(content: String, language: String): String = {
    val longestRun = "`+".r.findAllIn(content).map(_.length).foldLeft(0)(_ max _)
    val fence      = "`" * (longestRun + 1).max(3)
    s"$fence$language\n$content\n$fence\n"
  }

  def description(raw: JsObject, server: WazuhServerConfig): String = {
    val mitre = (raw \ "rule" \ "mitre").asOpt[JsObject]
    val summary = markdownTable(
      Seq(
        "Rule"        -> str(raw, "rule", "id").map(id => s"$id (level ${str(raw, "rule", "level").getOrElse("?")})"),
        "Description" -> str(raw, "rule", "description"),
        "Groups"      -> Some(strings(raw, "rule", "groups").mkString(", ")).filter(_.nonEmpty),
        "Agent" -> str(raw, "agent", "name").map(n =>
          s"$n (${str(raw, "agent", "id").getOrElse("?")}, ${str(raw, "agent", "ip").getOrElse("no IP")})"
        ),
        "Manager"      -> str(raw, "manager", "name"),
        "Wazuh server" -> Some(server.name),
        "Decoder"      -> str(raw, "decoder", "name"),
        "Location"     -> str(raw, "location"),
        "MITRE tactic" -> mitre.map(m => strings(m, "tactic").mkString(", ")).filter(_.nonEmpty),
        "MITRE technique" -> mitre
          .map(m => strings(m, "id").zipAll(strings(m, "technique"), "", "").map { case (i, t) => s"$i $t".trim }.mkString(", "))
          .filter(_.nonEmpty),
        "Compliance" -> Some(
          Seq("pci_dss", "gdpr", "hipaa", "nist_800_53", "tsc").flatMap(c => strings(raw, "rule", c).map(v => s"${c.toUpperCase}:$v")).mkString(", ")
        ).filter(_.nonEmpty)
      )
    )
    val fullLog = str(raw, "full_log").fold("")(log => s"\n### Log\n${codeBlock(log, "")}")
    val data    = (raw \ "data").asOpt[JsObject].fold("")(d => s"\n### Event data\n${codeBlock(Json.prettyPrint(d), "json")}")
    s"### Wazuh alert\n$summary$fullLog$data"
  }

  def externalLink(raw: JsObject, server: WazuhServerConfig): Option[String] =
    server.dashboardUrl.map { dashboard =>
      server
        .alertLinkTemplate
        .replace("{dashboard}", dashboard)
        .replace("{id}", str(raw, "id").getOrElse(""))
        .replace("{agentId}", str(raw, "agent", "id").getOrElse(""))
        .replace("{ruleId}", str(raw, "rule", "id").getOrElse(""))
    }

  def tags(raw: JsObject, server: WazuhServerConfig, config: WazuhAlertConfig): Set[String] =
    (config.tags ++
      Seq(Tags(Tags.server, server.name)) ++
      str(raw, "rule", "id").map(Tags(Tags.rule, _)) ++
      str(raw, "rule", "level").map(Tags(Tags.level, _)) ++
      str(raw, "agent", "id").map(Tags(Tags.agentId, _)) ++
      str(raw, "agent", "name").map(Tags(Tags.agent, _)) ++
      strings(raw, "rule", "groups").map(Tags(Tags.group, _)) ++
      strings(raw, "rule", "mitre", "id").map(Tags(Tags.mitre, _))).toSet

  def level(raw: JsObject): Int = str(raw, "rule", "level").flatMap(l => Try(l.toInt).toOption).getOrElse(0)

  def toAlert(raw: JsObject, server: WazuhServerConfig, config: WazuhAlertConfig, now: Date = new Date): Either[String, WazuhAlertDraft] =
    for {
      id <- str(raw, "id").toRight("the Wazuh alert has no id")
      _  <- (raw \ "rule").asOpt[JsObject].toRight("the Wazuh alert has no rule")
      _  <- if (level(raw) >= config.minimumLevel) Right(()) else Left(s"rule level ${level(raw)} is below the minimum level ${config.minimumLevel}")
    } yield {
      val alertTags = tags(raw, server, config)
      val title = Seq(
        str(raw, "rule", "description").orElse(str(raw, "rule", "id").map(r => s"Wazuh rule $r")),
        str(raw, "agent", "name").map(a => s"on $a")
      ).flatten.mkString(" ")
      WazuhAlertDraft(
        Alert(
          `type` = alertType,
          source = server.name,
          sourceRef = id,
          externalLink = externalLink(raw, server),
          title = title.take(512),
          description = description(raw, server),
          severity = config.severity(level(raw)),
          date = str(raw, "timestamp").flatMap(parseDate).getOrElse(now),
          lastSyncDate = now,
          tlp = config.tlp,
          pap = config.pap,
          read = false,
          follow = true,
          tags = alertTags.toSeq
        ),
        alertTags,
        observables(raw)
      )
    }
}
