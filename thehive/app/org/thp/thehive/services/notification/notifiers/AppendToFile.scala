package org.thp.thehive.services.notification.notifiers

import org.thp.scalligraph.BadConfigurationError
import org.thp.scalligraph.models.{Entity, Schema}
import org.thp.scalligraph.services.config.{ApplicationConfig, ConfigItem}
import org.thp.scalligraph.traversal.Graph
import org.thp.thehive.models.{Audit, Organisation, User}
import play.api.Configuration

import java.nio.charset.Charset
import java.nio.file.{Files, LinkOption, Path, Paths, StandardOpenOption}
import javax.inject.{Inject, Singleton}
import scala.concurrent.{ExecutionContext, Future}
import scala.util.{Failure, Success, Try}

/** TH4-001: AppendToFile wrote to any path the notification setting named, as the TheHive user.
  * It is now off unless application.conf (not the configuration API) turns it on, and then
  * writes only to regular files inside one directory:
  *
  *   notification.appendToFile.enabled = true
  *   notification.appendToFile.directory = "/var/log/thehive/notifications"
  */
@Singleton
class AppendToFileProvider @Inject() (
    appConfig: ApplicationConfig,
    configuration: Configuration,
    schema: Schema,
    ec: ExecutionContext
) extends NotifierProvider {
  override val name: String = "AppendToFile"

  val templateConfig: ConfigItem[String, String] =
    appConfig.item[String]("notification.appendToFile.template", "Template text to append")

  val baseUrlConfig: ConfigItem[String, String] =
    appConfig.item[String]("application.baseUrl", "Application base URL")

  lazy val enabled: Boolean = configuration.getOptional[Boolean]("notification.appendToFile.enabled").getOrElse(false)
  lazy val directory: Option[Path] =
    configuration.getOptional[String]("notification.appendToFile.directory").filter(_.trim.nonEmpty).map(d => Paths.get(d).toAbsolutePath.normalize)

  /** The file to append to, if it is a plain name inside the configured directory. */
  def allowedFile(filename: String): Try[Path] =
    directory match {
      case _ if !enabled => Failure(BadConfigurationError("The AppendToFile notifier is off (notification.appendToFile.enabled)"))
      case None          => Failure(BadConfigurationError("notification.appendToFile.directory is not set"))
      case Some(dir) =>
        val target = dir.resolve(filename).normalize
        if (filename.isEmpty || filename.contains('\u0000') || target.getParent != dir)
          Failure(BadConfigurationError(s"AppendToFile writes only to files directly in $dir"))
        else if (Files.isSymbolicLink(target) || (Files.exists(target, LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)))
          Failure(BadConfigurationError(s"AppendToFile will not write to $target: not a regular file"))
        else Success(target)
    }

  override def apply(config: Configuration): Try[Notifier] =
    for {
      filename <- config.getOrFail[String]("file")
      target   <- allowedFile(filename)
    } yield {
      val template = config.getOptional[String]("message").getOrElse(templateConfig.get)
      val charset  = config.getOptional[String]("charset").fold(Charset.defaultCharset())(Charset.forName)
      new AppendToFile(target.toString, template, charset, baseUrlConfig.get, schema, ec)
    }
}

class AppendToFile(filename: String, template: String, charset: Charset, baseUrl: String, val schema: Schema, implicit val ec: ExecutionContext)
    extends Notifier
    with Template {
  override val name: String = "AppendToFile"

  override def execute(
      audit: Audit with Entity,
      context: Option[Map[String, Seq[Any]] with Entity],
      `object`: Option[Map[String, Seq[Any]] with Entity],
      organisation: Organisation with Entity,
      user: Option[User with Entity]
  )(implicit
      graph: Graph
  ): Future[Unit] =
    buildMessage(template, audit, context, `object`, user, baseUrl).fold(
      Future.failed[Unit],
      message =>
        Future(
          Files.write(Paths.get(filename), message.getBytes(charset), StandardOpenOption.APPEND, StandardOpenOption.CREATE, LinkOption.NOFOLLOW_LINKS)
        ).map(_ => ())
    )
}
