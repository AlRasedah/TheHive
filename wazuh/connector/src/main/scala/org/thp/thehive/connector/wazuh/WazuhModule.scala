package org.thp.thehive.connector.wazuh

import com.google.inject.AbstractModule
import net.codingwell.scalaguice.{ScalaModule, ScalaMultibinder}
import org.thp.scalligraph.models.UpdatableSchema
import org.thp.thehive.connector.wazuh.models.WazuhSchemaDefinition
import org.thp.thehive.connector.wazuh.services.Connector
import org.thp.thehive.services.{Connector => TheHiveConnector}
import play.api.routing.{Router => PlayRouter}
import play.api.{Configuration, Environment}

/**
  * Wazuh connector: imports Wazuh alerts and runs Wazuh active responses from the SOAR.
  */
class WazuhModule(environment: Environment, configuration: Configuration) extends AbstractModule with ScalaModule {

  override def configure(): Unit = {
    val routerBindings = ScalaMultibinder.newSetBinder[PlayRouter](binder)
    routerBindings.addBinding.toProvider[WazuhRouter]
    val connectorBindings = ScalaMultibinder.newSetBinder[TheHiveConnector](binder)
    connectorBindings.addBinding.to[Connector]
    val schemaBindings = ScalaMultibinder.newSetBinder[UpdatableSchema](binder)
    schemaBindings.addBinding.to[WazuhSchemaDefinition]
    ()
  }
}
