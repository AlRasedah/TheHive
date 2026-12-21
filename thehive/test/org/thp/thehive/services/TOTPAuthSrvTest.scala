package org.thp.thehive.services

import org.apache.commons.codec.binary.Base32
import org.specs2.mutable.Specification

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** TH4-004 and TH4-007: TOTP secrets, wrong-code limit and replay protection. */
class TOTPAuthSrvTest extends Specification {
  val secret: String = new Base32().encodeToString(SecureRandomBytes(20))
  def codeAt(step: Long): Int = {
    val mac = Mac.getInstance("HmacSHA1")
    mac.init(new SecretKeySpec(new Base32().decode(secret), "HmacSHA1"))
    TOTPAuthSrv.codeAt(mac, step)
  }

  "TOTP codes" should {
    "match the previous, current and next 30-second step only" in {
      val now  = 1797880000000L
      val step = now / 30000
      TOTPAuthSrv.matchingStep(secret, codeAt(step), now) must beSome(step)
      TOTPAuthSrv.matchingStep(secret, codeAt(step - 1), now) must beSome(step - 1)
      TOTPAuthSrv.matchingStep(secret, codeAt(step + 1), now) must beSome(step + 1)
      TOTPAuthSrv.matchingStep(secret, codeAt(step - 3), now) must beNone
    }

    "come from distinct random secrets" in {
      SecureRandomBytes(20).toSeq must not(beEqualTo(SecureRandomBytes(20).toSeq))
    }
  }

  "TOTP guard" should {
    "accept a code once, then refuse it and earlier ones" in {
      val guard = new TotpGuard(5, 300000, () => 0L)
      guard.check("u")(() => Some(10L)) must beSuccessfulTry
      guard.check("u")(() => Some(10L)) must beFailedTry
      guard.check("u")(() => Some(9L)) must beFailedTry
      guard.check("u")(() => Some(11L)) must beSuccessfulTry
      guard.check("other")(() => Some(10L)) must beSuccessfulTry
    }

    "refuse every code after 5 wrong ones, until the window has passed" in {
      var now   = 0L
      val guard = new TotpGuard(5, 300000, () => now)
      (1 to 5).foreach(_ => guard.check("u")(() => None) must beFailedTry)
      var verified = false
      guard.check("u") { () => verified = true; Some(1L) } must beFailedTry
      verified must beFalse
      now = 300001L
      guard.check("u")(() => Some(1L)) must beSuccessfulTry
    }

    "forget wrong codes after a right one" in {
      val guard = new TotpGuard(2, 300000, () => 0L)
      guard.check("u")(() => None) must beFailedTry
      guard.check("u")(() => Some(1L)) must beSuccessfulTry
      guard.check("u")(() => None) must beFailedTry
      guard.check("u")(() => Some(2L)) must beSuccessfulTry
    }
  }
}
