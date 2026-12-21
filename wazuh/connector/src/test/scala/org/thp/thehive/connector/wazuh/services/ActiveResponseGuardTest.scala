package org.thp.thehive.connector.wazuh.services

import org.specs2.mutable.Specification
import play.api.Configuration

import scala.concurrent.duration._

/** TH4-014: active response guardrails. */
class ActiveResponseGuardTest extends Specification {

  def guard(conf: (String, Any)*)(clock: () => Long = () => 0L): ActiveResponseGuard =
    new ActiveResponseGuard(GuardrailSettings(Configuration(conf.map { case (k, v) => s"wazuh.activeResponse.guardrails.$k" -> v }: _*)), clock)

  val ip   = Some("srcip")
  val user = Some("dstuser")

  "Active response guardrails" should {
    "refuse every agent at once by default" in {
      guard()().checkAgents(Nil, allAgents = true) must beFailedTry
      guard("allowAllAgents" -> true)().checkAgents(Nil, allAgents = true) must beSuccessfulTry
    }

    "limit the number of agents" in {
      guard()().checkAgents((1 to 5).map(i => f"$i%03d"), allAgents = false) must beSuccessfulTry
      guard()().checkAgents((1 to 6).map(i => f"$i%03d"), allAgents = false) must beFailedTry
      guard("maxAgents" -> 2)().checkAgents(Seq("001", "002", "003"), allAgents = false) must beFailedTry
    }

    "protect the manager and configured agents" in {
      guard()().checkAgents(Seq("001", "000"), allAgents = false) must beFailedTry
      guard("protectedAgents" -> Seq("042"))().checkAgents(Seq("042"), allAgents = false) must beFailedTry
      guard("protectedAgents" -> Seq("042"))().checkAgents(Seq("043"), allAgents = false) must beSuccessfulTry
      // TH4-016: a protected agent UUID matches whatever its case in the configuration
      guard("protectedAgents" -> Seq("0F8FAD5B-D9CB-469F-A165-70867728950E"))()
        .checkAgents(Seq("0f8fad5b-d9cb-469f-a165-70867728950e"), allAgents = false) must beFailedTry
    }

    "never block loopback, link-local, multicast or broadcast addresses" in {
      val g = guard()()
      Seq("127.0.0.1", "127.8.9.10", "169.254.169.254", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "fe80::1", "::")
        .map(a => g.checkValue(ip, Some(a)).isFailure) must contain(beTrue).foreach
      g.checkValue(ip, Some("203.0.113.7")) must beSuccessfulTry
      g.checkValue(ip, Some("2001:db8::7")) must beSuccessfulTry
    }

    "never block a configured address block" in {
      val g = guard("protectedCidrs" -> Seq("10.0.0.0/24", "10.0.1.53", "2001:db8:1::/48"))()
      g.checkValue(ip, Some("10.0.0.200")) must beFailedTry
      g.checkValue(ip, Some("10.0.1.53")) must beFailedTry
      g.checkValue(ip, Some("10.0.1.54")) must beSuccessfulTry
      g.checkValue(ip, Some("10.0.2.1")) must beSuccessfulTry
      g.checkValue(ip, Some("2001:db8:1::9")) must beFailedTry
      g.checkValue(ip, Some("2001:db8:2::9")) must beSuccessfulTry
    }

    "refuse an IP value that is not an IP literal, without a DNS query" in {
      val g = guard()()
      g.checkValue(ip, Some("localhost")) must beFailedTry
      g.checkValue(ip, Some("example.com")) must beFailedTry
      g.checkValue(ip, Some("10.0.0.1; rm -rf /")) must beFailedTry
      g.checkValue(ip, Some("300.1.1.1")) must beFailedTry
    }

    "refuse a bad protected block in the configuration" in {
      guard("protectedCidrs" -> Seq("10.0.0.0/33"))() must throwA[IllegalArgumentException]
      guard("protectedCidrs" -> Seq("dc01.corp"))() must throwA[IllegalArgumentException]
    }

    "protect built-in and configured accounts, case-insensitively" in {
      val g = guard("protectedUsers" -> Seq("svc-backup"))()
      Seq("root", "Administrator", "SYSTEM", "wazuh", "SVC-Backup").map(u => g.checkValue(user, Some(u)).isFailure) must contain(beTrue).foreach
      g.checkValue(user, Some("jdoe")) must beSuccessfulTry
    }

    "protect krbtgt and LocalSystem, also with a domain" in {
      val g = guard()()
      Seq("krbtgt", "KRBTGT", "CORP\\krbtgt", "krbtgt@corp.local", "corp\\Administrator", "administrator@CORP.LOCAL", "LocalSystem", "NT AUTHORITY\\SYSTEM")
        .map(u => g.checkValue(user, Some(u)).isFailure) must contain(beTrue).foreach
      g.checkValue(user, Some("CORP\\jdoe")) must beSuccessfulTry
      g.checkValue(user, Some("jdoe@corp.local")) must beSuccessfulTry
    }

    "never block the address of the Wazuh server" in {
      val manager = Seq(java.net.InetAddress.getByName("10.0.0.5"))
      guard()().checkValue(ip, Some("10.0.0.5"), manager) must beFailedTry
      guard()().checkValue(ip, Some("10.0.0.6"), manager) must beSuccessfulTry
    }

    "ask for a second analyst for every agent, high-impact commands and several agents" in {
      val g = guard()()
      g.needsApproval("firewall-drop", Nil, allAgents = true) must beSome
      g.needsApproval("disable-account", Seq("001"), allAgents = false) must beSome
      g.needsApproval("restart-wazuh", Seq("001"), allAgents = false) must beSome
      g.needsApproval("firewall-drop", Seq("001", "002"), allAgents = false) must beSome
      g.needsApproval("firewall-drop", Seq("001"), allAgents = false) must beNone
      val loose = guard("approval.commands" -> Seq.empty[String], "approval.aboveAgents" -> 5)()
      loose.needsApproval("disable-account", Seq("001", "002"), allAgents = false) must beNone
      loose.needsApproval("firewall-drop", Nil, allAgents = true) must beSome
    }

    "limit the rate per organisation, and count only allowed responses" in {
      var now = 0L
      val g   = guard("maxPerWindow" -> 2, "window" -> "1 minute")(() => now)
      g.checkRate("cert") must beSuccessfulTry
      g.checkRate("cert") must beSuccessfulTry
      g.checkRate("cert") must beFailedTry
      g.recentCount("cert") must beEqualTo(2)
      g.checkRate("soc") must beSuccessfulTry
      now = 61.seconds.toMillis
      g.checkRate("cert") must beSuccessfulTry
    }

    "be built by Guice from application.conf" in {
      import com.google.inject.{AbstractModule, Guice}
      val injector = Guice.createInjector(new AbstractModule {
        override def configure(): Unit =
          bind(classOf[Configuration]).toInstance(Configuration("wazuh.activeResponse.guardrails.maxAgents" -> 3))
      })
      injector.getInstance(classOf[ActiveResponseGuard]).settings.maxAgents must beEqualTo(3)
    }

    "not count a refused request against the rate" in {
      val g = guard("maxPerWindow" -> 1)()
      g.check("cert", Seq("000"), allAgents = false, ip, Some("203.0.113.7")) must beFailedTry
      g.check("cert", Seq("001"), allAgents = false, ip, Some("127.0.0.1")) must beFailedTry
      g.recentCount("cert") must beEqualTo(0)
      g.check("cert", Seq("001"), allAgents = false, ip, Some("203.0.113.7")) must beSuccessfulTry
      g.check("cert", Seq("001"), allAgents = false, ip, Some("203.0.113.8")) must beFailedTry
    }
  }
}
