package org.thp.thehive.connector.wazuh.models

import org.thp.scalligraph.auth.AuthContext
import org.thp.scalligraph.models._
import org.thp.thehive.services.LocalUserSrv

import javax.inject.{Inject, Singleton}

@Singleton
class WazuhSchemaDefinition @Inject() () extends Schema with UpdatableSchema {
  // First version: the schema is created from the model list when the database is initialised
  val operations: Operations = Operations("thehive-wazuh").noop
    // TH4-014: second-analyst approval
    .addProperty[Option[String]]("WazuhAction", "reviewedBy")
  override lazy val modelList: Seq[Model] = Seq(WazuhAction.model)
  override val authContext: AuthContext   = LocalUserSrv.getSystemAuthContext
}
