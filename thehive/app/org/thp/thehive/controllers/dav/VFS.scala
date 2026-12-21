package org.thp.thehive.controllers.dav

import org.thp.scalligraph.auth.AuthContext
import org.thp.scalligraph.traversal.Graph
import org.thp.scalligraph.traversal.TraversalOps._
import org.thp.thehive.services.CaseOps._
import org.thp.thehive.services.LogOps._
import org.thp.thehive.services.ObservableOps._
import org.thp.thehive.services.TaskOps._
import org.thp.thehive.services.{CaseSrv, OrganisationSrv}

import javax.inject.{Inject, Singleton}
import scala.util.Try

@Singleton
class VFS @Inject() (caseSrv: CaseSrv, organisationSrv: OrganisationSrv) {

  /** TH4-003: every path below /cases resolves the case through the caller's organisation, as the
    * case list does. Before this, /cases/{number}/... reached any organisation's case by number.
    * A case number that is not a number resolves to nothing.
    */
  private def visibleCase(cid: String)(implicit graph: Graph, authContext: AuthContext) =
    caseSrv.startTraversal.getByNumber(Try(cid.toInt).getOrElse(-1)).visible(organisationSrv)

  def get(path: List[String])(implicit graph: Graph, authContext: AuthContext): Seq[Resource] =
    path match {
      case Nil | "" :: Nil                        => List(StaticResource(""))
      case "cases" :: Nil                         => List(StaticResource(""))
      case "cases" :: cid :: Nil                  => visibleCase(cid).toSeq.map(EntityResource(_, ""))
      case "cases" :: cid :: "observables" :: Nil => List(StaticResource(""))
      case "cases" :: cid :: "tasks" :: Nil       => List(StaticResource(""))
      case "cases" :: cid :: "observables" :: aid :: Nil =>
        visibleCase(cid)
          .observables
          .attachments
          .has(_.attachmentId, aid)
          .toSeq
          .map(AttachmentResource(_, emptyId = true))
      case "cases" :: cid :: "tasks" :: aid :: Nil =>
        visibleCase(cid)
          .tasks
          .logs
          .attachments
          .has(_.attachmentId, aid)
          .toSeq
          .map(AttachmentResource(_, emptyId = true))
      case _ => Nil
    }

  def list(path: List[String])(implicit graph: Graph, authContext: AuthContext): Seq[Resource] =
    path match {
      case Nil | "" :: Nil       => List(StaticResource("cases"))
      case "cases" :: Nil        => caseSrv.startTraversal.visible(organisationSrv).toSeq.map(c => EntityResource(c, c.number.toString))
      case "cases" :: cid :: Nil =>
        if (visibleCase(cid).exists) List(StaticResource("observables"), StaticResource("tasks")) else Nil
      case "cases" :: cid :: "observables" :: Nil =>
        visibleCase(cid)
          .observables
          .attachments
          .domainMap(AttachmentResource(_, emptyId = false))
          .toSeq
      case "cases" :: cid :: "tasks" :: Nil =>
        visibleCase(cid)
          .tasks
          .logs
          .attachments
          .domainMap(AttachmentResource(_, emptyId = false))
          .toSeq
      case _ => Nil
    }
}
