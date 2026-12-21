package org.thp.thehive.connector.wazuh.services

import com.sun.net.httpserver.{HttpExchange, HttpServer}
import org.thp.scalligraph.auth.AuthContext
import org.thp.scalligraph.models.{Database, DummyUserSrv, UpdatableSchema}
import org.thp.scalligraph.{AppBuilder, AuthorizationError, BadRequestError}
import org.thp.thehive.TestAppBuilder
import org.thp.thehive.connector.wazuh.models.WazuhSchemaDefinition
import org.thp.thehive.models.Permissions
import play.api.libs.json.{JsObject, Json}
import play.api.test.PlaySpecification

import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import scala.collection.JavaConverters._
import scala.concurrent.duration._
import scala.concurrent.{Await, ExecutionContext, Future}
import scala.util.Try

/** A stand-in for the Wazuh server API: authenticates anyone and records each active response it receives. */
class FakeWazuhApi {
  val received = new CopyOnWriteArrayList[String]()
  private val server: HttpServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0)
  private def answer(exchange: HttpExchange, body: String): Unit = {
    val bytes = body.getBytes(StandardCharsets.UTF_8)
    exchange.getResponseHeaders.add("Content-Type", "application/json")
    exchange.sendResponseHeaders(200, bytes.length.toLong)
    exchange.getResponseBody.write(bytes)
    exchange.close()
  }
  server.createContext("/security/user/authenticate", (e: HttpExchange) => answer(e, """{"data":{"token":"t"}}"""))
  server.createContext(
    "/active-response",
    { (e: HttpExchange) =>
      val agents = Option(e.getRequestURI.getQuery).getOrElse("").stripPrefix("agents_list=").split(',').filter(_.nonEmpty)
      received.add(s"${e.getRequestMethod} ${e.getRequestURI.getQuery}")
      answer(e, Json.stringify(Json.obj("message" -> "AR command was sent", "data" -> Json.obj("affected_items" -> agents, "failed_items" -> Nil))))
    }
  )
  server.start()
  val url: String          = s"http://127.0.0.1:${server.getAddress.getPort}"
  def sent: Seq[String]    = received.asScala.toSeq
  def stop(): Unit         = server.stop(0)
}

trait ApprovalFixture extends TestAppBuilder {
  override val databaseName: String = "wazuh"
  val wazuh                         = new FakeWazuhApi
  implicit val ec: ExecutionContext = ExecutionContext.global

  def analyst(login: String): AuthContext =
    DummyUserSrv(userId = login, organisation = "cert", permissions = Permissions.all).authContext
  val alice: AuthContext = analyst("certuser@thehive.local")
  val bob: AuthContext   = analyst("certadmin@thehive.local")

  def ttl: String = "1 hour"

  override def appConfigure: AppBuilder =
    super
      .appConfigure
      .multiBind[UpdatableSchema](classOf[WazuhSchemaDefinition])
      .addConfiguration(s"""wazuh.servers = [{name: lab, url: "${wazuh.url}", username: u, password: p}]""")
      .addConfiguration(s"wazuh.activeResponse.guardrails.approval.ttl = $ttl")

  def outcome[A](f: Future[A]): Try[A] = Try(Await.result(f, 30.seconds))

  def request(command: String, agents: Seq[String], value: Option[String]): ActiveResponseRequest =
    ActiveResponseRequest(None, command, agents, allAgents = false, value, Nil, Some("test"), None, None)
}

/** TH4-014: high-impact responses wait for a second analyst. */
class ActiveResponseApprovalTest extends PlaySpecification with ApprovalFixture {
  sequential

  "Active response approval" should {
    "send a single-agent block at once, and hold high-impact or multi-agent responses" in testApp { app =>
      val srv    = app[ActiveResponseSrv]
      val before = wazuh.sent.size
      outcome(srv.run(request("firewall-drop", Seq("001"), Some("203.0.113.7")))(alice, ec)).map(j => (j \ "status").as[String]) must beSuccessfulTry(
        "Success"
      )
      wazuh.sent.size must beEqualTo(before + 1)

      val held = Seq(
        request("disable-account", Seq("001"), Some("jdoe")),
        request("firewall-drop", Seq("001", "002"), Some("203.0.113.8"))
      ).map(r => outcome(srv.run(r)(alice, ec)).get)
      held.map(j => (j \ "status").as[String]) must contain(be_==("PendingApproval")).foreach
      (held.head \ "result" \ "approvalReason").as[String] must contain("high-impact")
      wazuh.sent.size must beEqualTo(before + 1)
      app[Database].roTransaction(implicit g => srv.pending(g, bob)).map(j => (j \ "_id").as[String]) must containTheSameElementsAs(
        held.map(j => (j \ "_id").as[String])
      )
    }

    "refuse approval by the requester, send on approval by a second analyst, and only once" in testApp { app =>
      val srv     = app[ActiveResponseSrv]
      val pending = outcome(srv.run(request("disable-account", Seq("001"), Some("jdoe")))(alice, ec)).get
      val id      = (pending \ "_id").as[String]
      val before  = wazuh.sent.size

      outcome(srv.approve(id, None)(alice, ec)) must beFailedTry.withThrowable[AuthorizationError]
      wazuh.sent.size must beEqualTo(before)

      val done: JsObject = outcome(srv.approve(id, Some("confirmed with the owner"))(bob, ec)).get
      (done \ "status").as[String] must beEqualTo("Success")
      (done \ "reviewedBy").as[String] must beEqualTo("certadmin@thehive.local")
      (done \ "_createdBy").as[String] must beEqualTo("certuser@thehive.local")
      (done \ "result" \ "approvalComment").as[String] must beEqualTo("confirmed with the owner")
      wazuh.sent.size must beEqualTo(before + 1)
      wazuh.sent.last must contain("agents_list=001")

      outcome(srv.approve(id, None)(bob, ec)) must beFailedTry.withThrowable[BadRequestError]
      wazuh.sent.size must beEqualTo(before + 1)
    }

    "let the requester reject their own request, and send nothing" in testApp { app =>
      val srv    = app[ActiveResponseSrv]
      val id     = (outcome(srv.run(request("restart-wazuh", Seq("001"), None))(alice, ec)).get \ "_id").as[String]
      val before = wazuh.sent.size
      srv.reject(id, Some("wrong agent"))(alice).map(j => (j \ "status").as[String]) must beSuccessfulTry("Rejected")
      outcome(srv.approve(id, None)(bob, ec)) must beFailedTry.withThrowable[BadRequestError]
      wazuh.sent.size must beEqualTo(before)
    }

    "still apply the guardrails to a request waiting for approval" in testApp { app =>
      val srv = app[ActiveResponseSrv]
      outcome(srv.run(request("disable-account", Seq("001"), Some("CORP\\krbtgt")))(alice, ec)) must beFailedTry.withThrowable[AuthorizationError]
      outcome(srv.run(request("disable-account", Seq("001"), Some("Administrator@corp.local")))(alice, ec)) must beFailedTry
        .withThrowable[AuthorizationError]
      // loopback, which is also the address of the stand-in Wazuh server
      outcome(srv.run(request("firewall-drop", Seq("001"), Some("127.0.0.1")))(alice, ec)) must beFailedTry
    }
  }

  step(wazuh.stop())
}

/** TH4-014: a request not approved within the ttl expires. */
class ActiveResponseApprovalExpiryTest extends PlaySpecification with ApprovalFixture {
  sequential
  override def ttl: String = "0 seconds"

  "An expired request" should {
    "not be listed nor approved" in testApp { app =>
      val srv = app[ActiveResponseSrv]
      val id  = (outcome(srv.run(request("disable-account", Seq("001"), Some("jdoe")))(alice, ec)).get \ "_id").as[String]
      Thread.sleep(5)
      app[Database].roTransaction(implicit g => srv.pending(g, bob)) must beEmpty
      outcome(srv.approve(id, None)(bob, ec)).failed.map(_.getMessage) must beSuccessfulTry(contain("expired"))
      app[Database].roTransaction(implicit g => srv.history(None, 10)(g, bob)).map(j => (j \ "status").as[String]) must contain("Expired")
    }
  }

  step(wazuh.stop())
}
