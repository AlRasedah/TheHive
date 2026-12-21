package org.thp.thehive.connector.misp.controllers.v0

import org.thp.scalligraph.AppBuilder
import org.thp.thehive.TestAppBuilder
import org.thp.thehive.connector.misp.services.{MispActor, TestMispClientProvider, TheHiveMispClient}
import play.api.test.{FakeRequest, PlaySpecification}

/** TH4-008: deleting every MISP alert needs the manageAlert permission. */
class MispCtrlTest extends PlaySpecification with TestAppBuilder {
  override def appConfigure: AppBuilder =
    super
      .appConfigure
      .`override`(
        _.bindToProvider[TheHiveMispClient, TestMispClientProvider]
          .bindActor[MispActor]("misp-actor")
      )

  "MISP controller" should {
    "refuse to clean MISP alerts for a read-only user" in testApp { app =>
      val result = app[MispCtrl].cleanMispAlerts(FakeRequest("DELETE", "/api/connector/misp/alert").withHeaders("user" -> "socro@thehive.local"))
      status(result) must equalTo(403).updateMessage(s => s"$s\n${contentAsString(result)}")
    }

    "clean MISP alerts for a user who manages alerts" in testApp { app =>
      val result = app[MispCtrl].cleanMispAlerts(FakeRequest("DELETE", "/api/connector/misp/alert").withHeaders("user" -> "certuser@thehive.local"))
      status(result) must equalTo(204).updateMessage(s => s"$s\n${contentAsString(result)}")
    }
  }
}
