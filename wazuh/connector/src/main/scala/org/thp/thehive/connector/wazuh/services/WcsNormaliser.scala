package org.thp.thehive.connector.wazuh.services

import play.api.libs.json._

import scala.util.Try

/**
  * Wazuh 5.0 sends findings in the Wazuh Common Schema (WCS) instead of the 4.x alert layout:
  * `wazuh.rule.id` is a UUID, `wazuh.rule.level` a word (informational, low, medium, high,
  * critical), `wazuh.agent.*` holds the agent, and the event uses ECS-style objects (`source.ip`,
  * `user.name`, `process.*`, `file.hash.*`, `url.*`, `threat.*`).
  *
  * This turns such a finding into the 4.x layout the alert mapper reads, so both versions give
  * the same alert, tags and observables. A 4.x alert is returned unchanged.
  *
  * Port of `normalize_wazuh_alert` in wazuh-thehive-soar (orchestrator/app/wazuh_v5.py), for the
  * fields TheHive uses.
  */
object WcsNormaliser {

  /** Wazuh 5.0 severity words, as numeric 4.x levels (Wazuh's migration guide: 1-3, 4-6, 7-9, 10-13, 14-16). */
  val levels: Map[String, Int] = Map(
    "informational" -> 3,
    "info"          -> 3,
    "low"           -> 5,
    "medium"        -> 8,
    "moderate"      -> 8,
    "high"          -> 12,
    "critical"      -> 15
  )

  private val MitreTag = """(?i)^(?:attack\.)?(t\d{4}(?:\.\d{3})?)$""".r

  private def lookup(json: JsValue, path: String): JsLookupResult =
    path.split('.').foldLeft[JsLookupResult](JsDefined(json))(_ \ _)

  private def str(json: JsValue, path: String): Option[String] =
    lookup(json, path).toOption.flatMap {
      case JsString(s) if s.trim.nonEmpty => Some(s.trim)
      case JsNumber(n)                    => Some(if (n.isWhole) n.toBigInt.toString else n.toString)
      case JsArray(values)                => values.collectFirst { case JsString(s) if s.trim.nonEmpty => s.trim }
      case _                              => None
    }

  private def first(json: JsValue, paths: String*): Option[String] = paths.iterator.map(str(json, _)).collectFirst { case Some(v) => v }

  private def list(json: JsValue, path: String): Seq[String] =
    lookup(json, path).toOption.toSeq.flatMap {
      case JsArray(values) => values.collect { case JsString(s) if s.trim.nonEmpty => s.trim }
      case JsString(s) if s.trim.nonEmpty => Seq(s.trim)
      case _                              => Nil
    }

  /** The finding itself, when it comes as an OpenSearch hit (`_source`). */
  private def document(raw: JsObject): JsObject =
    (raw \ "_source").asOpt[JsObject].filter(_ => (raw \ "rule").isEmpty).getOrElse(raw)

  def isWcs(raw: JsObject): Boolean = {
    val doc = document(raw)
    (doc \ "wazuh").asOpt[JsObject].exists(w => Seq("rule", "agent", "integration").exists(k => (w \ k).isDefined)) ||
    (doc \ "rule" \ "level").asOpt[String].exists(l => levels.contains(l.trim.toLowerCase))
  }

  def level(doc: JsObject): Int =
    first(doc, "wazuh.rule.level", "rule.level").fold(0) { l =>
      levels.getOrElse(l.toLowerCase, Try(l.toInt).getOrElse(0))
    }

  def normalise(raw: JsObject): JsObject =
    if (!isWcs(raw)) raw
    else {
      val doc      = document(raw)
      val ruleId   = first(doc, "wazuh.rule.id", "rule.id").getOrElse("wazuh-v5-finding")
      val title    = first(doc, "wazuh.rule.title", "wazuh.rule.name", "wazuh.rule.description", "rule.title", "rule.name", "rule.description")
      val ruleTags = (list(doc, "wazuh.rule.tags") ++ list(doc, "rule.tags") ++ list(doc, "tags")).distinct
      val integration = first(doc, "wazuh.integration.name", "event.module")
      val groups = (list(doc, "rule.groups") ++ list(doc, "wazuh.rule.groups") ++ integration.toSeq ++
        list(doc, "event.category") ++ ruleTags.filterNot(t => MitreTag.findFirstIn(t).isDefined || t.contains(':'))).map(_.toLowerCase).distinct
      val mitreIds = (list(doc, "threat.technique.id") ++ list(doc, "threat.technique.subtechnique.id") ++
        ruleTags.collect { case MitreTag(id) => id.toUpperCase }).distinct
      val tactics = list(doc, "threat.tactic.name").distinct

      val agentId   = first(doc, "wazuh.agent.id", "agent.id").getOrElse("000")
      val agentName = first(doc, "wazuh.agent.name", "agent.name", "wazuh.agent.host.hostname", "host.hostname", "host.name")
      val agentIp   = first(doc, "wazuh.agent.host.ip", "agent.ip", "host.ip")

      val srcIp      = first(doc, "source.ip", "client.ip")
      val dstIp      = first(doc, "destination.ip", "server.ip")
      val srcUser    = first(doc, "user.name")
      val targetUser = first(doc, "user.target.name")
      val url        = first(doc, "url.original", "url.full")
      val dnsQuery   = first(doc, "dns.question.name")
      val processExe = first(doc, "process.executable", "process.name")
      val commandLine = first(doc, "process.command_line")
      val filePath   = first(doc, "file.path", "file.target_path")
      val isFim      = groups.contains("syscheck") || groups.contains("fim")
      def hashes(prefix: String) = Seq("md5", "sha1", "sha256").flatMap(a => str(doc, s"$prefix.hash.$a").map(a -> _.toLowerCase))
      val processHashes = hashes("process") ++ (if (isFim) Nil else hashes("file"))

      val existingData = (doc \ "data").asOpt[JsObject].getOrElse(JsObject.empty)
      val winEventData = JsObject(
        Seq(
          processExe.map("image"                                                                -> JsString(_)),
          commandLine.map("commandLine"                                                         -> JsString(_)),
          dnsQuery.map("queryName"                                                              -> JsString(_)),
          Some(processHashes).filter(_.nonEmpty).map(h => "hashes" -> JsString(h.map { case (a, v) => s"${a.toUpperCase}=$v" }.mkString(","))),
          if (isFim) None else filePath.map("targetFilename"                                    -> JsString(_))
        ).flatten
      )
      val data = JsObject(
        Seq(
          srcIp.map("srcip"                                              -> JsString(_)),
          dstIp.map("dstip"                                              -> JsString(_)),
          srcUser.map("srcuser"                                          -> JsString(_)),
          targetUser.orElse(srcUser).map("dstuser"                       -> JsString(_)),
          url.map("url"                                                  -> JsString(_)),
          Some(winEventData).filter(_.fields.nonEmpty).map(w => "win" -> Json.obj("eventdata" -> w))
        ).flatten
      ) ++ existingData
      val syscheck =
        if (!isFim) JsObject.empty
        else
          JsObject(
            filePath.map("path" -> JsString(_)).toSeq ++
              hashes("file").map { case (a, v) => s"${a}_after" -> JsString(v) }
          )

      val rule = Json.obj(
        "id"          -> ruleId,
        "level"       -> level(doc),
        "description" -> title.getOrElse[String]("Wazuh 5.0 finding"),
        "groups"      -> groups
      ) ++ first(doc, "wazuh.rule.level", "rule.level").fold(Json.obj())(l => Json.obj("v5_level" -> l.toLowerCase)) ++
        (if (mitreIds.isEmpty && tactics.isEmpty) Json.obj() else Json.obj("mitre" -> Json.obj("id" -> mitreIds, "tactic" -> tactics)))

      val id = first(doc, "event.id", "wazuh.finding.id", "id")
        .orElse(str(raw, "_id"))
        .getOrElse(s"$ruleId-$agentId-${first(doc, "@timestamp", "timestamp").getOrElse("")}")

      JsObject(
        Seq(
          Some("id"       -> JsString(id)),
          first(doc, "@timestamp", "timestamp").map("timestamp" -> JsString(_)),
          Some("rule"     -> rule),
          Some("agent" -> (Json.obj("id" -> agentId) ++ JsObject(agentName.map("name" -> JsString(_)).toSeq ++ agentIp.map("ip" -> JsString(_))))),
          Some("manager" -> (doc \ "wazuh" \ "cluster").asOpt[JsObject].orElse((doc \ "manager").asOpt[JsObject]).getOrElse(Json.obj())),
          Some("data"     -> data).filter(_._2.fields.nonEmpty),
          Some("syscheck" -> syscheck).filter(_._2.fields.nonEmpty),
          first(doc, "message", "event.original", "full_log").map("full_log" -> JsString(_)),
          first(doc, "wazuh.protocol.location", "log.file.path", "location").map("location" -> JsString(_)),
          Some("wazuh_version" -> JsNumber(5))
        ).flatten
      )
    }
}
