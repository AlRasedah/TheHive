package org.thp.thehive.services

import org.thp.scalligraph.BadRequestError
import org.thp.scalligraph.controllers.FFile

import java.io.InputStream
import java.nio.file.Files
import java.util.Base64
import scala.util.{Failure, Success, Try}

/**
  * TH4-010: an avatar is a PNG, JPEG, GIF or WebP image of at most `maxSize` bytes. Its type comes from
  * its first bytes, never from the uploader, so an SVG (scripts) or HTML file cannot be stored as an
  * avatar and served from TheHive's origin.
  */
object AvatarImage {
  val maxSize: Int = 1024 * 1024

  val png  = "image/png"
  val jpeg = "image/jpeg"
  val gif  = "image/gif"
  val webp = "image/webp"
  val servedTypes: Set[String] = Set(png, jpeg, gif, webp)

  /** Content type served for a stored avatar: images only, whatever was stored before this check. */
  def servedType(storedType: String): String =
    if (servedTypes.contains(storedType.toLowerCase)) storedType.toLowerCase else "application/octet-stream"

  private def startsWith(bytes: Array[Byte], offset: Int, magic: Int*): Boolean =
    bytes.length >= offset + magic.length && magic.indices.forall(i => (bytes(offset + i) & 0xff) == magic(i))

  private def ascii(s: String): Seq[Int] = s.map(_.toInt)

  def contentType(head: Array[Byte]): Option[String] =
    if (startsWith(head, 0, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) Some(png)
    else if (startsWith(head, 0, 0xff, 0xd8, 0xff)) Some(jpeg)
    else if (startsWith(head, 0, ascii("GIF87a"): _*) || startsWith(head, 0, ascii("GIF89a"): _*)) Some(gif)
    else if (startsWith(head, 0, ascii("RIFF"): _*) && startsWith(head, 8, ascii("WEBP"): _*)) Some(webp)
    else None

  private def imageType(head: Array[Byte]): Try[String] =
    contentType(head).fold[Try[String]](Failure(BadRequestError("An avatar must be a PNG, JPEG, GIF or WebP image")))(Success(_))

  /** Decodes a Base64 avatar (the v1 user update) after checking its size. */
  def decode(base64: String): Try[(Array[Byte], String)] = {
    val data = base64.trim
    if (data.length.toLong > (maxSize.toLong + 2) / 3 * 4) Failure(BadRequestError(s"An avatar may not exceed ${maxSize / 1024} KiB"))
    else
      Try(Base64.getDecoder.decode(data))
        .recoverWith { case _: IllegalArgumentException => Failure(BadRequestError("The avatar is not valid Base64")) }
        .flatMap(bytes => imageType(bytes).map(bytes -> _))
  }

  /** Checks an uploaded avatar file and gives it the content type of what it holds. */
  def check(file: FFile): Try[FFile] =
    Try(Files.size(file.filepath)).flatMap {
      case size if size > maxSize => Failure(BadRequestError(s"An avatar may not exceed ${maxSize / 1024} KiB"))
      case _ =>
        val is: InputStream = Files.newInputStream(file.filepath)
        try {
          val head = new Array[Byte](16)
          var read = 0
          var n    = 0
          while (read < head.length && n >= 0) {
            n = is.read(head, read, head.length - read)
            if (n > 0) read += n
          }
          imageType(head.take(read)).map(t => file.copy(contentType = t))
        } finally is.close()
    }
}
