package org.thp.thehive.connector.wazuh.services

import org.thp.client.Cidr
import org.thp.scalligraph.{AuthorizationError, BadRequestError}
import play.api.Configuration

import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import javax.inject.{Inject, Singleton}
import scala.concurrent.duration._
import scala.util.{Failure, Success, Try}

/** Settings of the active response guardrails, from application.conf (wazuh.activeResponse.guardrails). */
case class GuardrailSettings(
    allowAllAgents: Boolean,
    maxAgents: Int,
    protectedAgents: Set[String],
    protectedCidrs: Seq[Cidr],
    protectedUsers: Set[String],
    maxPerWindow: Int,
    window: FiniteDuration,
    approvalCommands: Set[String],
    approvalAboveAgents: Int,
    approvalTtl: FiniteDuration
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
  val builtInUsers: Set[String] =
    Set("root", "administrator", "system", "nt authority\\system", "localsystem", "krbtgt", "wazuh", "ossec")

  /** The forms an account name is compared in: as given, without a DOMAIN\ prefix, without an @domain suffix. */
  def accountForms(value: String): Set[String] = {
    val v          = value.trim.toLowerCase
    val noDomain   = v.substring(v.lastIndexOf('\\') + 1)
    val noUpnRealm = noDomain.takeWhile(_ != '@')
    Set(v, noDomain, noUpnRealm).filter(_.nonEmpty)
  }

  val defaultApprovalCommands: Seq[String] = Seq("disable-account", "restart-wazuh")

  def apply(configuration: Configuration): GuardrailSettings = {
    val c = configuration.getOptional[Configuration]("wazuh.activeResponse.guardrails").getOrElse(Configuration.empty)
    def strings(key: String) = c.getOptional[Seq[String]](key).getOrElse(Nil).map(_.trim).filter(_.nonEmpty)
    GuardrailSettings(
      allowAllAgents = c.getOptional[Boolean]("allowAllAgents").getOrElse(false),
      maxAgents = c.getOptional[Int]("maxAgents").getOrElse(5).max(1),
      protectedAgents = strings("protectedAgents").map(_.trim.toLowerCase).toSet + "000", // UUIDs in any case (TH4-016)
      protectedCidrs = (builtInCidrs ++ strings("protectedCidrs")).map(Cidr.parse(_).get),
      protectedUsers = builtInUsers ++ strings("protectedUsers").map(_.toLowerCase),
      maxPerWindow = c.getOptional[Int]("maxPerWindow").getOrElse(10).max(1),
      window = c.getOptional[FiniteDuration]("window").getOrElse(1.minute),
      approvalCommands = c.getOptional[Seq[String]]("approval.commands").getOrElse(defaultApprovalCommands).map(_.trim).filter(_.nonEmpty).toSet,
      approvalAboveAgents = c.getOptional[Int]("approval.aboveAgents").getOrElse(1).max(0),
      approvalTtl = c.getOptional[FiniteDuration]("approval.ttl").getOrElse(1.hour)
    )
  }
}

/** TH4-014: limits on what one active response may reach. A request is refused when it
  *  - targets every agent (allAgents) unless application.conf allows it,
  *  - names more agents than maxAgents, or a protected agent (000, the manager, always),
  *  - would block a protected address (loopback, link-local, multicast, and the configured
  *    blocks: DNS servers, gateways, domain controllers, the SOC and the Wazuh managers),
  *  - would block the address of the Wazuh server it goes through,
  *  - would disable a protected account (root, Administrator, SYSTEM, krbtgt, wazuh and the configured
  *    ones, also as DOMAIN\\name or name@domain),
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

  /** managerAddresses: the addresses of the Wazuh server the response goes through, never blocked
    * (an agent that blocks its manager stops reporting).
    */
  def checkValue(parameter: Option[String], value: Option[String], managerAddresses: Seq[InetAddress] = Nil): Try[Unit] =
    (parameter, value) match {
      case (Some(p), Some(v)) if p.endsWith("ip") =>
        Cidr.address(v) match {
          case None                                                     => Failure(BadRequestError(s"$v is not a valid IP address"))
          case Some(a) if settings.protectedCidrs.exists(_.contains(a)) => Failure(AuthorizationError(s"$v is a protected address"))
          case Some(a) if managerAddresses.contains(a)                  => Failure(AuthorizationError(s"$v is the address of the Wazuh server"))
          case Some(_)                                                  => Success(())
        }
      case (Some(p), Some(v)) if p.endsWith("user") && GuardrailSettings.accountForms(v).exists(settings.protectedUsers.contains) =>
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

  def check(
      organisation: String,
      agents: Seq[String],
      allAgents: Boolean,
      parameter: Option[String],
      value: Option[String],
      managerAddresses: Seq[InetAddress] = Nil
  ): Try[Unit] =
    for {
      _ <- checkAgents(agents, allAgents)
      _ <- checkValue(parameter, value, managerAddresses)
      _ <- checkRate(organisation)
    } yield ()

  /** TH4-014: whether a live response needs a second analyst before it runs. */
  def needsApproval(commandName: String, agents: Seq[String], allAgents: Boolean): Option[String] =
    if (allAgents) Some("it targets every agent")
    else if (settings.approvalCommands.contains(commandName)) Some(s"$commandName is a high-impact command")
    else if (agents.size > settings.approvalAboveAgents) Some(s"it targets more than ${settings.approvalAboveAgents} agents")
    else None

  def recentCount(organisation: String): Int = Option(recent.get(organisation)).map(_.size).getOrElse(0)
}
