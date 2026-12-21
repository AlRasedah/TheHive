package org.thp.thehive.connector.misp.services

import akka.stream.scaladsl.Source
import akka.util.ByteString
import org.thp.scalligraph.AppBuilder
import org.thp.scalligraph.auth.AuthContext
import org.thp.scalligraph.models.{Database, DummyUserSrv}
import org.thp.scalligraph.traversal.TraversalOps._
import org.thp.thehive.TestAppBuilder
import org.thp.thehive.models.{Observable, Permissions}
import org.thp.thehive.services.AlertSrv
import play.api.test.PlaySpecification

/** TH4-011: a MISP attachment larger than misp.attachment.maxSize is not imported. */
class MispAttachmentLimitTest extends PlaySpecification with TestAppBuilder {
  sequential

  implicit val authContext: AuthContext =
    DummyUserSrv(userId = "certuser@thehive.local", organisation = "cert", permissions = Permissions.all).authContext

  override def appConfigure: AppBuilder =
    super
      .appConfigure
      .bindToProvider[TheHiveMispClient, TestMispClientProvider]
      .addConfiguration("misp.attachment.maxSize = 16 bytes")

  val observable: Observable = Observable(Some("sample"), 2, ioc = false, sighted = false, None, "file", Nil)

  "MISP attachment import" should {
    "refuse an attachment over the limit and keep one under it" in testApp { app =>
      def importAttachment(name: String, content: String) =
        app[Database].tryTransaction { implicit graph =>
          app[AlertSrv].startTraversal.getOrFail("Alert").flatMap { alert =>
            app[MispImportSrv]
              .updateOrCreateAttachmentObservable(alert, observable, name, "application/octet-stream", Source(content.grouped(4).map(ByteString(_)).toList), creation = true)
          }
        }
      app[MispImportSrv].maxAttachmentSize must equalTo(16L)
      importAttachment("big.bin", "x" * 17).failed.map(_.getMessage) must beSuccessfulTry(
        "MISP attachment big.bin is larger than 16 bytes (misp.attachment.maxSize)"
      )
      importAttachment("small.bin", "y" * 16) must beSuccessfulTry
    }
  }
}
