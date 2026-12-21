package org.thp.thehive.services.notification.notifiers

import org.thp.scalligraph.models.Schema
import org.thp.scalligraph.services.config.ApplicationConfig
import org.thp.thehive.TestAppBuilder
import org.thp.thehive.services.notification.{NotificationActor, NotificationConfig}
import play.api.Configuration
import play.api.libs.json.Json
import play.api.test.PlaySpecification

import java.nio.file.{Files, Path}
import scala.concurrent.ExecutionContext

/** TH4-001: AppendToFile is off unless application.conf turns it on, and then writes only to
  * regular files directly inside one directory. Users' own settings cannot use it, nor webhooks.
  */
class AppendToFileTest extends PlaySpecification with TestAppBuilder {

  def provider(app: org.thp.scalligraph.AppBuilder, conf: (String, Any)*): AppendToFileProvider =
    new AppendToFileProvider(app[ApplicationConfig], Configuration(conf: _*), app[Schema], app[ExecutionContext])

  def withDir[A](f: Path => A): A = {
    val dir = Files.createTempDirectory("appendtofile").toRealPath()
    try f(dir)
    finally {
      Files.walk(dir).sorted(java.util.Comparator.reverseOrder()).forEach(p => Files.deleteIfExists(p))
      ()
    }
  }

  "AppendToFile notifier" should {
    "be off by default" in testApp { app =>
      provider(app).allowedFile("/tmp/x.log") must beFailedTry
      provider(app).apply(Configuration("file" -> "/tmp/x.log")) must beFailedTry
    }

    "need a directory when on" in testApp { app =>
      provider(app, "notification.appendToFile.enabled" -> true).allowedFile("x.log") must beFailedTry
    }

    "write only to files directly in the directory" in testApp { app =>
      withDir { dir =>
        val p = provider(app, "notification.appendToFile.enabled" -> true, "notification.appendToFile.directory" -> dir.toString)
        p.allowedFile("alerts.log") must beSuccessfulTry(dir.resolve("alerts.log"))
        p.allowedFile(dir.resolve("alerts.log").toString) must beSuccessfulTry(dir.resolve("alerts.log"))
        p.allowedFile("../alerts.log") must beFailedTry
        p.allowedFile("/etc/passwd") must beFailedTry
        p.allowedFile("sub/alerts.log") must beFailedTry
        p.allowedFile("") must beFailedTry
        p.allowedFile(".") must beFailedTry
        p.apply(Configuration("file" -> "alerts.log")) must beSuccessfulTry
        p.apply(Configuration("file" -> "/etc/thehive/application.conf")) must beFailedTry
      }
    }

    "refuse a symbolic link or a directory in place of the file" in testApp { app =>
      withDir { dir =>
        val outside = Files.createTempFile("appendtofile-outside", ".log")
        try {
          Files.createSymbolicLink(dir.resolve("link.log"), outside)
          Files.createDirectory(dir.resolve("adir"))
          val p = provider(app, "notification.appendToFile.enabled" -> true, "notification.appendToFile.directory" -> dir.toString)
          p.allowedFile("link.log") must beFailedTry
          p.allowedFile("adir") must beFailedTry
        } finally Files.deleteIfExists(outside)
      }
    }
  }

  "user notification settings" should {
    "drop AppendToFile and webhook notifiers, keep the others" in {
      def conf(name: String) =
        Json.obj("delegate" -> false, "trigger" -> Json.obj("name" -> "AnyEvent"), "notifier" -> Json.obj("name" -> name)).as[NotificationConfig]
      val kept = NotificationActor.userAllowed(Seq(conf("AppendToFile"), conf("webhook"), conf("Webhook "), conf("Mattermost"), conf("Emailer")))
      kept.map(_.notifierConfig.get[String]("name")) must containTheSameElementsAs(Seq("Mattermost", "Emailer"))
    }
  }
}
