package org.thp.thehive.controllers

import akka.actor.ActorSystem
import akka.stream.Materializer
import play.api.http.{DefaultHttpErrorHandler, SecretConfiguration, SessionConfiguration}
import play.api.libs.crypto.{DefaultCSRFTokenSigner, DefaultCookieSigner}
import play.api.mvc._
import play.api.test.{FakeRequest, PlaySpecification}
import play.api.{Configuration, Environment}
import play.filters.csrf.CSRF.{SignedTokenProvider, DefaultErrorHandler => CsrfErrorHandler}
import play.filters.csrf.{CSRFConfig, CSRFFilter}
import play.filters.headers.{SecurityHeadersConfig, SecurityHeadersFilter}

import java.time.Clock

/** TH4-009: the CSRF and security header filters are on, with TheHive's settings. */
class HttpFiltersTest extends PlaySpecification {
  implicit val system: ActorSystem = ActorSystem("HttpFiltersTest")
  implicit val mat: Materializer   = Materializer(system)

  // Play's own loading: reference.conf files plus play/reference-overrides.conf
  val configuration: Configuration = Configuration.load(Environment.simple())

  val okAction: EssentialAction = new ActionBuilder.IgnoringBody()(system.dispatcher)(Results.Ok("ok"))

  val csrfConfig: CSRFConfig = CSRFConfig.fromConfiguration(configuration)
  val signer                 = new DefaultCSRFTokenSigner(new DefaultCookieSigner(SecretConfiguration("x" * 32)), Clock.systemUTC())
  val csrf = new CSRFFilter(
    csrfConfig,
    signer,
    SessionConfiguration(),
    new SignedTokenProvider(signer),
    CsrfErrorHandler
  )
  val headers = new SecurityHeadersFilter(SecurityHeadersConfig.fromConfiguration(configuration))

  def run(filter: EssentialFilter, request: FakeRequest[AnyContentAsEmpty.type]) = call(filter(okAction), request)

  "HTTP filters" should {
    "be enabled" in {
      configuration.get[Seq[String]]("play.filters.enabled") must contain(
        allOf("play.filters.csrf.CSRFFilter", "play.filters.headers.SecurityHeadersFilter")
      )
      configuration.get[String]("play.http.session.sameSite") must equalTo("strict")
      configuration.get[Boolean]("play.http.session.httpOnly") must beTrue
    }

    "add security headers" in {
      val result = run(headers, FakeRequest("GET", "/index.html"))
      header("X-Frame-Options", result) must beSome("DENY")
      header("X-Content-Type-Options", result) must beSome("nosniff")
      header("Referrer-Policy", result) must beSome("no-referrer")
      val csp = header("Content-Security-Policy", result).getOrElse("")
      csp must contain("frame-ancestors 'none'")
      csp must contain("object-src 'none'")
      csp must contain("script-src 'self' 'unsafe-eval';")
    }

    "keep a stricter policy an action sets for itself (the avatar)" in {
      val sandboxed: EssentialAction =
        new ActionBuilder.IgnoringBody()(system.dispatcher)(Results.Ok("img").withHeaders("Content-Security-Policy" -> "default-src 'none'; sandbox"))
      val result = call(headers(sandboxed), FakeRequest("GET", "/api/v1/user/x/avatar"))
      header("Content-Security-Policy", result) must beSome("default-src 'none'; sandbox")
      header("X-Content-Type-Options", result) must beSome("nosniff")
    }

    "refuse a state change signed in with the session cookie and no token" in {
      csrfConfig.cookieName must beSome("THEHIVE-XSRF-TOKEN")
      csrfConfig.headerName must equalTo("X-THEHIVE-XSRF-TOKEN")
      status(run(csrf, FakeRequest("POST", "/api/v1/case").withHeaders("Cookie" -> "THEHIVE-SESSION=abc"))) must equalTo(403)
      status(run(csrf, FakeRequest("DELETE", "/api/v1/case/1").withHeaders("Cookie" -> "THEHIVE-SESSION=abc"))) must equalTo(403)
    }

    "accept it with the token the page received" in {
      val page  = run(csrf, FakeRequest("GET", "/index.html").withHeaders("Accept" -> "text/html"))
      val token = cookies(page).get("THEHIVE-XSRF-TOKEN").map(_.value)
      token must beSome
      def signedIn(header: String) =
        FakeRequest("POST", "/api/v1/case")
          .withCookies(Cookie("THEHIVE-SESSION", "abc"), Cookie("THEHIVE-XSRF-TOKEN", token.get))
          .withHeaders("Cookie" -> s"THEHIVE-SESSION=abc; THEHIVE-XSRF-TOKEN=${token.get}", "X-THEHIVE-XSRF-TOKEN" -> header)
      val post = signedIn(token.get)
      status(run(csrf, post)) must equalTo(200)
      status(run(csrf, signedIn("forged"))) must equalTo(403)
    }

    "not check API key requests, which carry no cookie" in {
      status(run(csrf, FakeRequest("POST", "/api/v1/case").withHeaders("Authorization" -> "Bearer key"))) must equalTo(200)
      status(run(csrf, FakeRequest("GET", "/api/v1/case").withHeaders("Cookie" -> "THEHIVE-SESSION=abc"))) must equalTo(200)
    }
  }
}
