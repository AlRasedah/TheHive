package org.thp.thehive.connector.wazuh.services

import org.thp.scalligraph.{AuthorizationError, BadRequestError}
import play.api.Configuration

import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import javax.inject.{Inject, Singleton}
import scala.concurrent.duration._
import scala.util.{Failure, Success, Try}

/** An address block, such as 10.0.0.0/8 or fe80::/10. */
case class Cidr(network: Array[Byte], prefix: Int) {
  def contains(address: InetAddress): Boolean = {
    val bytes = address.getAddress
    bytes.length == network.length && {
      val full = prefix / 8
      val rest = prefix % 8
      (0 until full).forall(i => bytes(i) == network(i)) &&
      (rest == 0 || ((bytes(full) ^ network(full)) & (0xff << (8 - rest)) & 0xff) == 0)
    }
  }
}

object Cidr {
  private val literal = "^[0-9a-fA-F:.]+$"

  /** An IP literal only: never a host name, so parsing never makes a DNS query. */
  def address(value: String): Option[InetAddress] = {
    val v = value.trim
    if (v.nonEmpty && v.matches(literal) && WazuhAlertMapper.isIp(v)) Try(InetAddress.getByName(v)).toOption else None
  }

  def parse(value: String): Try[Cidr] = {
    val (ip, bits) = value.trim.split('/') match {
      case Array(a)    => (a, None)
      case Array(a, b) => (a, Try(b.toInt).toOption.orElse(Some(-1)))
      case _           => ("", None)
    }
    address(ip) match {
      case Some(a) =>
        val max    = a.getAddress.length * 8
        val prefix = bits.getOrElse(max)
        if (prefix < 0 || prefix > max) Failure(new IllegalArgumentException(s"$value is not a valid address block"))
        else Success(Cidr(a.getAddress, prefix))
      case None => Failure(new IllegalArgumentException(s"$value is not a valid address block"))
    }
  }
}

/** Settings of the active response guardrails, from application.conf (wazuh.activeResponse.guardrails). */
case class GuardrailSettings(
    allowAllAgents: Boolean,
    maxAgents: Int,
    protectedAgents: Set[String],
    protectedCidrs: Seq[Cidr],
    protectedUsers: Set[String],
    maxPerWindow: Int,
    window: FiniteDuration
)

object GuardrailSettings {

  /** Addresses that are never blocked, whatever the configuration adds: blocking them cuts an agent
    * off from itself, from its manager, or from every host at once.
    */
  val builtInCidrs: Seq[String] = Seq(
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "::/128",
    "::1/128",
    "fe80::/10",
    "ff00::/8"
  )
  val builtInUsers: Set[String] = Set("root", "administrator", "system", "nt authority\\system", "wazuh", "ossec")

  def apply(configuration: Configuration): GuardrailSettings = {
    val c = configuration.getOptional[Configuration]("wazuh.activeResponse.guardrails").getOrElse(Configuration.empty)
    def strings(key: String) = c.getOptional[Seq[String]](key).getOrElse(Nil).map(_.trim).filter(_.nonEmpty)
    GuardrailSettings(
      allowAllAgents = c.getOptional[Boolean]("allowAllAgents").getOrElse(false),
      maxAgents = c.getOptional[Int]("maxAgents").getOrElse(5).max(1),
      protectedAgents = strings("protectedAgents").toSet + "000",
      protectedCidrs = (builtInCidrs ++ strings("protectedCidrs")).map(Cidr.parse(_).get),
      protectedUsers = builtInUsers ++ strings("protectedUsers").map(_.toLowerCase),
      maxPerWindow = c.getOptional[Int]("maxPerWindow").getOrElse(10).max(1),
      window = c.getOptional[FiniteDuration]("window").getOrElse(1.minute)
    )
  }
}

/** TH4-014: limits on what one active response may reach. A request is refused when it
  *  - targets every agent (allAgents) unless application.conf allows it,
  *  - names more agents than maxAgents, or a protected agent (000, the manager, always),
  *  - would block a protected address (loopback, link-local, multicast, and the configured
  *    blocks: DNS servers, gateways, domain controllers, the SOC and the Wazuh managers),
  *  - would disable a protected account (root, Administrator, SYSTEM, wazuh and the configured ones),
  *  - comes after maxPerWindow responses of the same organisation within the window.
  * The settings are read from application.conf only, not through the configuration API, so an
  * administrator session cannot loosen them.
  */
@Singleton
class ActiveResponseGuard(val settings: GuardrailSettings, clock: () => Long) {
  @Inject() def this(configuration: Configuration) = this(GuardrailSettings(configuration), () => System.currentTimeMillis())

  private val recent = new ConcurrentHashMap[String, Vector[Long]]()

  def checkAgents(agents: Seq[String], allAgents: Boolean): Try[Unit] =
    if (allAgents && !settings.allowAllAgents)
      Failure(AuthorizationError("An active response on every agent is not allowed (wazuh.activeResponse.guardrails.allowAllAgents)"))
    else if (agents.size > settings.maxAgents)
      Failure(BadRequestError(s"An active response may reach at most ${settings.maxAgents} agents, not ${agents.size}"))
    else
      agents.find(settings.protectedAgents.contains) match {
        case Some(a) => Failure(AuthorizationError(s"Agent $a is protected from active responses"))
        case None    => Success(())
      }

  def checkValue(parameter: Option[String], value: Option[String]): Try[Unit] =
    (parameter, value) match {
      case (Some(p), Some(v)) if p.endsWith("ip") =>
        Cidr.address(v) match {
          case None                                                   => Failure(BadRequestError(s"$v is not a valid IP address"))
          case Some(a) if settings.protectedCidrs.exists(_.contains(a)) => Failure(AuthorizationError(s"$v is a protected address"))
          case Some(_)                                                => Success(())
        }
      case (Some(p), Some(v)) if p.endsWith("user") && settings.protectedUsers.contains(v.trim.toLowerCase) =>
        Failure(AuthorizationError(s"$v is a protected account"))
      case _ => Success(())
    }

  /** Counts the response if it is allowed; call it last, once every other check passed. */
  def checkRate(organisation: String): Try[Unit] = {
    val now     = clock()
    val horizon = now - settings.window.toMillis
    var allowed = false
    recent.compute(
      organisation,
      (_, previous) => {
        val kept = Option(previous).getOrElse(Vector.empty).filter(_ > horizon)
        allowed = kept.size < settings.maxPerWindow
        if (allowed) kept :+ now else kept
      }
    )
    if (allowed) Success(())
    else
      Failure(
        BadRequestError(
          s"Too many active responses: at most ${settings.maxPerWindow} in ${settings.window.toSeconds}s for organisation $organisation"
        )
      )
  }

  def check(organisation: String, agents: Seq[String], allAgents: Boolean, parameter: Option[String], value: Option[String]): Try[Unit] =
    for {
      _ <- checkAgents(agents, allAgents)
      _ <- checkValue(parameter, value)
      _ <- checkRate(organisation)
    } yield ()

  def recentCount(organisation: String): Int = Option(recent.get(organisation)).map(_.size).getOrElse(0)
}
