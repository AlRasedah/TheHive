package org.thp.thehive.services

import java.security.SecureRandom

/** TH4-004: API keys, TOTP secrets and stream IDs come from the operating system's secure random
  * source. scala.util.Random (java.util.Random) has 48 bits of state: a few outputs predict the rest.
  */
object SecureRandomBytes {
  private val random = new SecureRandom()

  def apply(size: Int): Array[Byte] = {
    val bytes = Array.ofDim[Byte](size)
    random.nextBytes(bytes)
    bytes
  }

  def nextInt(bound: Int): Int = random.nextInt(bound)
}
