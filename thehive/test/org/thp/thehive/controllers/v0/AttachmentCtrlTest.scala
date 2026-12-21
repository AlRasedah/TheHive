package org.thp.thehive.controllers.v0

import akka.stream.scaladsl.Source
import akka.util.ByteString
import org.thp.scalligraph.auth.AuthContext
import org.thp.scalligraph.models.{Database, DummyUserSrv}
import org.thp.scalligraph.traversal.TraversalOps._
import org.thp.thehive.TestAppBuilder
import org.thp.thehive.models.{Observable, ObservableAttachment}
import org.thp.thehive.services.AttachmentOps._
import org.thp.thehive.services.{AttachmentSrv, ObservableSrv}
import play.api.test.{FakeRequest, PlaySpecification}

/** TH4-002: attachments are downloaded only through something the caller's organisation can see. */
class AttachmentCtrlTest extends PlaySpecification with TestAppBuilder {
  implicit val authContext: AuthContext = DummyUserSrv(userId = "admin@thehive.local").authContext
  val data: String                      = "DataFromAttachmentCtrlTest"
  val dataId: String                    = "810384dd79918958607f6a6e4c90f738c278c847b408864ea7ce84ee1970bcdf"
  // "attachment-hello" in the test data hangs off observable "helloworld", which is shared with
  // the cert and soc organisations, not with pug.
  val helloId: String = "a4bf1f6be616bf6a0de2ff6264de43a64bb768d38c783ec2bc74b5d4dcf5f889"

  /** Stores `data` and attaches it to the observable that carries attachment-hello. */
  def attachToSharedObservable(app: org.thp.scalligraph.AppBuilder): Unit =
    app[Database].tryTransaction { implicit graph =>
      for {
        attachment <- app[AttachmentSrv].create("test.txt", data.length.toLong, "text/plain", Source.single(ByteString(data)))
        observable <- app[AttachmentSrv].startTraversal.getByAttachmentId(helloId).in[ObservableAttachment].v[Observable].getOrFail("Observable")
        _          <- app[ObservableSrv].observableAttachmentSrv.create(ObservableAttachment(), observable, attachment)
      } yield ()
    }.get

  def download(app: org.thp.scalligraph.AppBuilder, user: String, id: String) =
    app[AttachmentCtrl].download(id, None)(FakeRequest("GET", s"/api/v0/datastore/$id").withHeaders("user" -> user))

  def downloadZip(app: org.thp.scalligraph.AppBuilder, user: String, id: String) =
    app[AttachmentCtrl].downloadZip(id, Some("lol"))(FakeRequest("GET", s"/api/v0/datastorezip/$id").withHeaders("user" -> user))

  "download an attachment of an observable the organisation can see" in testApp { app =>
    attachToSharedObservable(app)
    val result = download(app, "certuser@thehive.local", dataId)
    status(result)                        must equalTo(200).updateMessage(s => s"$s\n${contentAsString(result)}")
    header("Content-Disposition", result) must beSome(s"""attachment; filename="$dataId"""")
    contentAsString(result)(defaultAwaitTimeout, app[akka.stream.Materializer]) must equalTo(data)
  }

  "download a zipped attachment of an observable the organisation can see" in testApp { app =>
    attachToSharedObservable(app)
    val result = downloadZip(app, "socuser@thehive.local", dataId)
    status(result)                        must equalTo(200).updateMessage(s => s"$s\n${contentAsString(result)}")
    header("Content-Disposition", result) must beSome("attachment; filename=\"lol.zip\"")
  }

  "encrypt the zipped attachment with AES-256, not ZipCrypto (TH4-011)" in testApp { app =>
    import net.lingala.zip4j.ZipFile
    import net.lingala.zip4j.model.enums.{AesKeyStrength, EncryptionMethod}
    attachToSharedObservable(app)
    val result = downloadZip(app, "socuser@thehive.local", dataId)
    status(result) must equalTo(200)
    val zip = java.nio.file.Files.createTempFile("th4-011-", ".zip")
    java.nio.file.Files.write(zip, contentAsBytes(result)(defaultAwaitTimeout, app[akka.stream.Materializer]).toArray)
    val zipFile = new ZipFile(zip.toFile, "malware".toCharArray)
    val entry   = zipFile.getFileHeaders.get(0)
    entry.isEncrypted must beTrue
    entry.getEncryptionMethod must equalTo(EncryptionMethod.AES)
    entry.getAesExtraDataRecord.getAesKeyStrength must equalTo(AesKeyStrength.KEY_STRENGTH_256)
    val is = zipFile.getInputStream(entry)
    try scala.io.Source.fromInputStream(is).mkString must equalTo(data)
    finally { is.close(); java.nio.file.Files.delete(zip) }
  }

  "refuse an attachment of an observable another organisation owns" in testApp { app =>
    attachToSharedObservable(app)
    status(download(app, "puguser@thehive.local", dataId))    must equalTo(404)
    status(downloadZip(app, "puguser@thehive.local", dataId)) must equalTo(404)
  }

  "refuse an attachment that nothing links to" in testApp { app =>
    app[Database].tryTransaction { implicit graph =>
      app[AttachmentSrv].create("test.txt", data.length.toLong, "text/plain", Source.single(ByteString(data)))
    }
    status(download(app, "certuser@thehive.local", dataId))    must equalTo(404)
    status(downloadZip(app, "certuser@thehive.local", dataId)) must equalTo(404)
  }

  "limit attachment visibility to the current organisation" in testApp { app =>
    import org.thp.thehive.services.OrganisationSrv
    def visibleAs(user: String, org: String) =
      app[Database].roTransaction { implicit graph =>
        val ac = DummyUserSrv(userId = user, organisation = org).authContext
        app[AttachmentSrv].startTraversal.getByAttachmentId(helloId).visible(app[OrganisationSrv])(ac).exists
      }
    visibleAs("certuser@thehive.local", "cert") must beTrue
    visibleAs("socuser@thehive.local", "soc")   must beTrue
    visibleAs("puguser@thehive.local", "pug")   must beFalse
  }
}
