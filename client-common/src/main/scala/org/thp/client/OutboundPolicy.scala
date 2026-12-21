package org.thp.client

import com.typesafe.config.{Config, ConfigFactory}
import play.api.Logger

import java.net.{InetAddress, URI}
import scala.collection.JavaConverters._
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
  private val ipv4 = """^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""".r

  def isIpLiteral(value: String): Boolean =
    value match {
      case ipv4(a, b, c, d) => Seq(a, b, c, d).forall(_.toInt <= 255)
      case v                => v.contains(':') && v.matches("^[0-9a-fA-F:.]+$")
    }

  /** An IP literal only: never a host name, so parsing never makes a DNS query. */
  def address(value: String): Option[InetAddress] = {
    val v = value.trim.stripPrefix("[").stripSuffix("]")
    if (v.nonEmpty && isIpLiteral(v)) Try(InetAddress.getByName(v)).toOption else None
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

/** TH4-005: where TheHive's outgoing HTTP clients (webhooks, Mattermost, Cortex, MISP, Wazuh) may
  * connect. Read from application.conf only (`thehive.outbound`), never from the configuration API:
  *
  *   thehive.outbound {
  *     allowLoopback = false     # 127.0.0.0/8 and ::1
  *     allowInsecureTls = false  # honour ssl.loose.acceptAnyCertificate / disableHostnameVerification
  *     followRedirects = false   # a redirect could lead past these checks
  *     deniedCidrs = []          # more blocks to refuse, e.g. the Docker host network
  *     allowedHosts = []         # if not empty, the only host names and addresses allowed
  *   }
  *
  * Link-local addresses (169.254.0.0/16, including the cloud metadata service 169.254.169.254, and
  * fe80::/10), the unspecified address and multicast are always refused. Private networks stay
  * reachable: Cortex, MISP, Wazuh and the SOAR usually live there. Host names are resolved and every
  * address they resolve to is checked; the HTTP client resolves again when it connects, so a DNS
  * server that answers differently the second time is not covered: use allowedHosts for that.
  */
case class OutboundPolicy(
    allowLoopback: Boolean,
    allowInsecureTls: Boolean,
    followRedirects: Boolean,
    deniedCidrs: Seq[Cidr],
    allowedHosts: Set[String],
    resolve: String => Seq[InetAddress] = host => InetAddress.getAllByName(host).toSeq
) {
  import OutboundPolicy._

  def deniedAddress(address: InetAddress): Option[String] =
    if (address.isAnyLocalAddress) Some("the unspecified address")
    else if (address.isLinkLocalAddress || linkLocal.exists(_.contains(address))) Some("a link-local address (cloud metadata service)")
    else if (address.isMulticastAddress) Some("a multicast address")
    else if (!allowLoopback && (address.isLoopbackAddress || loopback.exists(_.contains(address)))) Some("a loopback address")
    else if (alwaysDenied.exists(_.contains(address)) || deniedCidrs.exists(_.contains(address))) Some("a denied address")
    else None

  def check(url: String): Try[Unit] =
    Try(new URI(url)).toOption.filter(u => u.getHost != null && u.getHost.nonEmpty) match {
      case None => Failure(OutboundDenied(s"$url is not a valid URL"))
      case Some(uri) if !Option(uri.getScheme).map(_.toLowerCase).exists(allowedSchemes.contains) =>
        Failure(OutboundDenied(s"$url: only http and https are allowed"))
      case Some(uri) =>
        val host = uri.getHost.stripPrefix("[").stripSuffix("]").toLowerCase
        if (allowedHosts.nonEmpty && !allowedHosts.contains(host)) Failure(OutboundDenied(s"$host is not in thehive.outbound.allowedHosts"))
        else
          Try(Cidr.address(host).toSeq match {
            case Nil       => resolve(host)
            case addresses => addresses
          }) match {
            case Failure(error) => Failure(OutboundDenied(s"$host cannot be resolved (${error.getMessage})"))
            case Success(addresses) =>
              addresses.view.flatMap(a => deniedAddress(a).map(r => s"$host is $r (${a.getHostAddress})")).headOption match {
                case Some(reason) => Failure(OutboundDenied(s"Outgoing request refused: $reason"))
                case None         => Success(())
              }
          }
    }
}

case class OutboundDenied(message: String) extends IllegalArgumentException(message)

object OutboundPolicy {
  lazy val logger: Logger           = Logger(getClass)
  val allowedSchemes: Set[String]   = Set("http", "https")
  val linkLocal: Seq[Cidr]          = Seq("169.254.0.0/16", "fe80::/10").map(Cidr.parse(_).get)
  val loopback: Seq[Cidr]           = Seq("127.0.0.0/8", "::1/128").map(Cidr.parse(_).get)
  // 0.0.0.0/8, broadcast, the AWS IPv6 metadata address and the Alibaba Cloud metadata address
  val alwaysDenied: Seq[Cidr] = Seq("0.0.0.0/8", "255.255.255.255/32", "fd00:ec2::254/128", "100.100.100.200/32").map(Cidr.parse(_).get)

  def fromConfig(config: Config): OutboundPolicy = {
    val c = if (config.hasPath("thehive.outbound")) config.getConfig("thehive.outbound") else ConfigFactory.empty()
    def bool(key: String) = c.hasPath(key) && c.getBoolean(key)
    def strings(key: String) =
      if (c.hasPath(key)) c.getStringList(key).asScala.toList.map(_.trim).filter(_.nonEmpty) else Nil
    OutboundPolicy(
      allowLoopback = bool("allowLoopback"),
      allowInsecureTls = bool("allowInsecureTls"),
      followRedirects = bool("followRedirects"),
      deniedCidrs = strings("deniedCidrs").map(Cidr.parse(_).get),
      allowedHosts = strings("allowedHosts").map(_.toLowerCase).toSet
    )
  }

  /** The policy of this TheHive instance, from application.conf. */
  lazy val default: OutboundPolicy = fromConfig(ConfigFactory.load())

  /** For the offline migration tool, which reads an Elasticsearch URL given by its operator. */
  val permissive: OutboundPolicy = OutboundPolicy(allowLoopback = true, allowInsecureTls = true, followRedirects = true, Nil, Set.empty)
}
