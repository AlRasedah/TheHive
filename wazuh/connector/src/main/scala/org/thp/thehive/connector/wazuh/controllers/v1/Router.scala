package org.thp.thehive.connector.wazuh.controllers.v1

import org.thp.scalligraph.NotFoundError
import play.api.routing.Router.Routes
import play.api.routing.SimpleRouter
import play.api.routing.sird._

import javax.inject.{Inject, Singleton}

@Singleton
class Router @Inject() (wazuhCtrl: WazuhCtrl) extends SimpleRouter {

  override val routes: Routes = {
    case GET(p"/status")                          => wazuhCtrl.status
    case GET(p"/servers")                         => wazuhCtrl.servers
    case GET(p"/servers/$server/agents")          => wazuhCtrl.agents(server)
    case GET(p"/servers/$server/commands")        => wazuhCtrl.managerCommands(server)
    case GET(p"/commands")                        => wazuhCtrl.commands
    case POST(p"/active-response")                => wazuhCtrl.runActiveResponse
    case GET(p"/active-response")                 => wazuhCtrl.history
    case GET(p"/active-response/pending")         => wazuhCtrl.pendingActiveResponses
    case POST(p"/active-response/$id/approve")    => wazuhCtrl.approveActiveResponse(id)
    case POST(p"/active-response/$id/reject")     => wazuhCtrl.rejectActiveResponse(id)
    case GET(p"/context/$contextType/$contextId") => wazuhCtrl.context(contextType, contextId)
    case POST(p"/alert")                          => wazuhCtrl.ingestAlert
    case r                                        => throw NotFoundError(s"${r.uri} not found")
  }
}
