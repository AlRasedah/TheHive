package org.thp.thehive.connector.wazuh.models

import org.thp.scalligraph.models.{DefineIndex, IndexType}
import org.thp.scalligraph.{BuildVertexEntity, EntityId}
import play.api.libs.json.JsObject

/**
  * Record of an active response run from the SOAR on Wazuh agents.
  *
  * @param server         name of the Wazuh server that received the request
  * @param commandName    name of the command in the SOAR catalog
  * @param command        command sent to Wazuh
  * @param agents         targeted agent IDs (empty means all agents)
  * @param arguments      extra arguments sent to the script
  * @param parameters     alert fields sent to the script (srcip, dstuser, ...)
  * @param status         Success, PartialFailure or Failure; PendingApproval while it waits for a second
  *                       analyst, then Approved (being sent), Rejected or Expired (TH4-014)
  * @param result         Wazuh API answer (affected and failed agents) or error
  * @param comment        justification given by the analyst
  * @param contextType    Case, Alert or Observable the response was run from (none when run from the agent page)
  * @param contextId      id of that entity
  * @param organisationId organisation of the analyst
  * @param reviewedBy     the second analyst who approved or rejected it (TH4-014)
  */
@BuildVertexEntity
@DefineIndex(IndexType.standard, "organisationId")
@DefineIndex(IndexType.standard, "contextId")
@DefineIndex(IndexType.standard, "server")
case class WazuhAction(
    server: String,
    commandName: String,
    command: String,
    agents: Seq[String],
    arguments: Seq[String],
    parameters: JsObject,
    status: String,
    result: JsObject,
    comment: Option[String],
    contextType: Option[String],
    contextId: Option[String],
    organisationId: EntityId,
    reviewedBy: Option[String] = None
)
