package org.thp.thehive.controllers.v1

import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.classic.{Level, LoggerContext}
import ch.qos.logback.core.read.ListAppender
import org.slf4j.LoggerFactory
import org.thp.thehive.TestAppBuilder
import play.api.test.{FakeRequest, PlaySpecification}

import scala.collection.JavaConverters._

/** TH4-011: log level changes are limited and recorded. */
class AdminCtrlLogLevelTest extends PlaySpecification with TestAppBuilder {
  sequential

  "log level change" should {
    "be refused for OFF, ALL, unknown levels and the security log, and recorded otherwise" in testApp { app =>
      def setLevel(logger: String, level: String) =
        status(app[AdminCtrl].setLogLevel(logger, level)(FakeRequest("POST", s"/api/v1/admin/log/set/$logger/$level").withHeaders("user" -> "admin@thehive.local")))

      app[AdminCtrl] // builds the application first: its start resets the logging configuration
      val context  = LoggerFactory.getILoggerFactory.asInstanceOf[LoggerContext]
      val recorder = new ListAppender[ILoggingEvent]
      recorder.start()
      val security = context.getLogger(AdminCtrl.securityLoggerName)
      security.addAppender(recorder)
      try {
        setLevel("org.thp.th4011", "OFF") must equalTo(400)
        setLevel("org.thp.th4011", "ALL") must equalTo(400)
        setLevel("org.thp.th4011", "LOUD") must equalTo(400)
        setLevel(AdminCtrl.securityLoggerName, "ERROR") must equalTo(400)
        setLevel(AdminCtrl.securityLoggerName + ".x", "ERROR") must equalTo(400)
        context.getLogger("org.thp.th4011").getLevel must beNull
        recorder.list.asScala must beEmpty

        setLevel("ROOT", "ERROR") must equalTo(204)
        setLevel("org.thp.th4011", "debug") must equalTo(204)
        context.getLogger("org.thp.th4011").getLevel must equalTo(Level.DEBUG)
        val messages = recorder.list.asScala.map(_.getFormattedMessage)
        messages must contain(beMatching(".*admin@thehive.local set the log level of ROOT to ERROR.*"))
        messages must contain("admin@thehive.local set the log level of org.thp.th4011 to DEBUG (was inherited)")
        recorder.list.asScala.map(_.getLevel).distinct must equalTo(Seq(Level.WARN))
      } finally {
        security.detachAppender(recorder)
        context.getLogger("ROOT").setLevel(Level.INFO)
        context.getLogger("org.thp.th4011").setLevel(null)
      }
    }

    "need the platform permission" in testApp { app =>
      status(
        app[AdminCtrl].setLogLevel("org.thp.th4011", "DEBUG")(FakeRequest("POST", "/").withHeaders("user" -> "certadmin@thehive.local"))
      ) must equalTo(403)
    }
  }
}
