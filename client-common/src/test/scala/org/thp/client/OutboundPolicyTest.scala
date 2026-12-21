package org.thp.client

import com.typesafe.config.ConfigFactory
import com.typesafe.sslconfig.ssl.{SSLConfigSettings, SSLLooseConfig}
import org.specs2.mutable.Specification
import play.api.libs.ws.WSClientConfig
import play.api.libs.ws.ahc.AhcWSClientConfig

import java.net.InetAddress

/** TH4-005: outgoing requests of webhooks and connectors. */
class OutboundPolicyTest extends Specification {
  // A fake DNS: no query leaves the test.
  val dns: Map[String, Seq[String]] = Map(
    "cortex"        -> Seq("172.18.0.5"),
    "wazuh-soar"    -> Seq("172.18.0.9"),
    "metadata.test" -> Seq("169.254.169.254"),
    "split.test"    -> Seq("203.0.113.10", "127.0.0.1"),
    "public.test"   -> Seq("203.0.113.10")
  )
  def resolve(host: String): Seq[InetAddress] =
    dns.getOrElse(host, throw new java.net.UnknownHostException(host)).map(a => InetAddress.getByName(a))

  def policy(conf: String = ""): OutboundPolicy = OutboundPolicy.fromConfig(ConfigFactory.parseString(conf)).copy(resolve = resolve)

  "Outbound policy" should {
    "allow private networks, where Cortex, MISP, Wazuh and the SOAR live" in {
      policy().check("http://cortex:9001/api") must beSuccessfulTry
      policy().check("http://wazuh-soar:8000/webhooks/thehive") must beSuccessfulTry
      policy().check("https://10.0.0.5:55000") must beSuccessfulTry
      policy().check("https://public.test/hook") must beSuccessfulTry
    }

    "always refuse link-local and metadata addresses, by IP or by name" in {
      Seq(
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.test/",
        "http://[fe80::1]/",
        "http://[fd00:ec2::254]/",
        "http://100.100.100.200/",
        "http://0.0.0.0:9000/",
        "http://[::ffff:169.254.169.254]/"
      ).map(u => u -> policy("thehive.outbound.allowLoopback = true").check(u).isFailure) must contain((u: (String, Boolean)) => u._2 must beTrue).forall
    }

    "refuse loopback unless allowed" in {
      policy().check("http://127.0.0.1:9000/api") must beFailedTry
      policy().check("http://[::1]:9000/") must beFailedTry
      policy().check("http://split.test/") must beFailedTry
      policy("thehive.outbound.allowLoopback = true").check("http://127.0.0.1:9000/api") must beSuccessfulTry
    }

    "accept http and https only" in {
      policy().check("file:///etc/passwd") must beFailedTry
      policy().check("gopher://cortex:70/") must beFailedTry
      policy().check("ftp://public.test/") must beFailedTry
      policy().check("not a url") must beFailedTry
      policy().check("http:///nohost") must beFailedTry
    }

    "refuse configured blocks and hosts that do not resolve" in {
      policy("""thehive.outbound.deniedCidrs = ["172.18.0.0/16"]""").check("http://cortex:9001/") must beFailedTry
      policy().check("http://unknown.test/") must beFailedTry
    }

    "keep to allowedHosts when it is set" in {
      val p = policy("""thehive.outbound.allowedHosts = ["wazuh-soar", "Cortex"]""")
      p.check("http://wazuh-soar:8000/") must beSuccessfulTry
      p.check("http://cortex:9001/") must beSuccessfulTry
      p.check("https://public.test/") must beFailedTry
    }

    "reject a bad block in the configuration" in {
      policy("""thehive.outbound.deniedCidrs = ["10.0.0.0/40"]""") must throwA[IllegalArgumentException]
    }
  }

  "ProxyWS configuration" should {
    val insecure = AhcWSClientConfig(
      WSClientConfig(
        followRedirects = true,
        ssl = SSLConfigSettings().withLoose(SSLLooseConfig().withAcceptAnyCertificate(true).withDisableHostnameVerification(true))
      )
    )

    "ignore redirects and certificate check opt-outs by default" in {
      val hardened = ProxyWS.harden(insecure, policy())
      hardened.wsClientConfig.followRedirects must beFalse
      hardened.wsClientConfig.ssl.loose.acceptAnyCertificate must beFalse
      hardened.wsClientConfig.ssl.loose.disableHostnameVerification must beFalse
    }

    "fail a refused request when it runs, not when it is built" in {
      import akka.actor.ActorSystem
      import akka.stream.Materializer
      import java.net.ServerSocket
      import scala.concurrent.Await
      import scala.concurrent.duration.DurationInt
      implicit val system: ActorSystem = ActorSystem("ProxyWSPolicyTest")
      val listener                     = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
      listener.setSoTimeout(1000)
      val ws = new ProxyWS(AhcWSClientConfig(), None, Materializer(system), policy())
      try {
        val request = ws.url(s"http://127.0.0.1:${listener.getLocalPort}/") must not(throwA[Throwable])
        Await.result(ws.url(s"http://127.0.0.1:${listener.getLocalPort}/").get(), 5.seconds) must throwA[OutboundDenied]
        Await.result(ws.url(s"http://127.0.0.1:${listener.getLocalPort}/").withMethod("GET").stream(), 5.seconds) must throwA[OutboundDenied]
        Await.result(ws.url("file:///etc/passwd").get(), 5.seconds) must throwA[OutboundDenied]
        // nothing reached the loopback listener
        listener.accept() must throwA[java.net.SocketTimeoutException]
        request
      } finally {
        listener.close()
        ws.close()
        system.terminate()
      }
    }

    "keep them when application.conf allows them" in {
      val hardened = ProxyWS.harden(insecure, policy("thehive.outbound { allowInsecureTls = true, followRedirects = true }"))
      hardened.wsClientConfig.followRedirects must beTrue
      hardened.wsClientConfig.ssl.loose.acceptAnyCertificate must beTrue
    }
  }
}
