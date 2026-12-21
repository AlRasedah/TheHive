package org.thp.thehive.services

import org.specs2.mutable.Specification
import org.thp.scalligraph.controllers.FFile

import java.nio.file.Files

/** TH4-010: what an avatar may be. */
class AvatarImageTest extends Specification {
  def bytes(b: Int*): Array[Byte] = b.map(_.toByte).toArray

  def file(content: Array[Byte], contentType: String): FFile = {
    val f = Files.createTempFile("avatar", ".bin")
    Files.write(f, content)
    f.toFile.deleteOnExit()
    FFile("avatar", f, contentType)
  }

  "Avatar images" should {
    "be recognised from their first bytes" in {
      AvatarImage.contentType(bytes(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0)) must beSome("image/png")
      AvatarImage.contentType(bytes(0xff, 0xd8, 0xff, 0xe0)) must beSome("image/jpeg")
      AvatarImage.contentType("GIF89a...".getBytes) must beSome("image/gif")
      AvatarImage.contentType("RIFF\u0000\u0000\u0000\u0000WEBPVP8 ".getBytes) must beSome("image/webp")
      AvatarImage.contentType("<svg onload=alert(1)>".getBytes) must beNone
      AvatarImage.contentType("<html><script>".getBytes) must beNone
      AvatarImage.contentType(bytes(0x89, 0x50)) must beNone
      AvatarImage.contentType(Array.emptyByteArray) must beNone
    }

    "take the type of an upload from its bytes, not from the uploader" in {
      AvatarImage.check(file(bytes(0xff, 0xd8, 0xff, 0xe0, 1, 2), "image/svg+xml")).map(_.contentType) must beSuccessfulTry("image/jpeg")
      AvatarImage.check(file("<svg onload=alert(1)/>".getBytes, "image/png")) must beFailedTry
      AvatarImage.check(file(bytes(0xff, 0xd8, 0xff) ++ new Array[Byte](AvatarImage.maxSize), "image/jpeg")) must beFailedTry
    }

    "be served only as images" in {
      AvatarImage.servedType("image/svg+xml") must beEqualTo("application/octet-stream")
      AvatarImage.servedType("text/html") must beEqualTo("application/octet-stream")
      AvatarImage.servedType("image/JPEG") must beEqualTo("image/jpeg")
    }

    "refuse bad or oversized Base64 before decoding all of it" in {
      AvatarImage.decode("@@@") must beFailedTry
      AvatarImage.decode("A" * (AvatarImage.maxSize * 2)) must beFailedTry
      AvatarImage.decode(java.util.Base64.getEncoder.encodeToString(bytes(0xff, 0xd8, 0xff, 0xdb))).map(_._2) must beSuccessfulTry("image/jpeg")
    }
  }
}
