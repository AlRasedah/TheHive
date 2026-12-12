package org.thp.thehive.connector.wazuh

import org.thp.thehive.connector.wazuh.controllers.v1
import play.api.routing.Router

import javax.inject.{Inject, Provider, Singleton}

@Singleton
class WazuhRouter @Inject() (routerV1: v1.Router) extends Provider[Router] {
  lazy val get: Router = routerV1.withPrefix("/api/connector/wazuh/")
}
