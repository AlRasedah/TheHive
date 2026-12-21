package org.thp.thehive.services

import org.apache.commons.codec.binary.Base32
import org.thp.scalligraph.auth._
import org.thp.scalligraph.models.Database
import org.thp.scalligraph.services.config.{ApplicationConfig, ConfigItem}
import org.thp.scalligraph.traversal.Graph
import org.thp.scalligraph.traversal.TraversalOps._
import org.thp.scalligraph.{AuthenticationError, EntityIdOrName, MultiFactorCodeRequired}
import play.api.Configuration
import play.api.mvc.RequestHeader

import java.net.URI
import java.util.Date
import java.util.concurrent.{ConcurrentHashMap, TimeUnit}
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.inject.{Inject, Provider, Singleton}
import scala.collection.immutable
import scala.util.{Failure, Success, Try}

class TOTPAuthSrv(
    configuration: Configuration,
    appConfig: ApplicationConfig,
    availableAuthProviders: immutable.Set[AuthSrvProvider],
    userSrv: UserSrv,
    db: Database
) extends MultiAuthSrv(configuration, appConfig, availableAuthProviders) {
  override val name: String = "totp"

  val enabledConfig: ConfigItem[Boolean, Boolean] = appConfig.item[Boolean]("auth.multifactor.enabled", "multifactor activation")
  def enabled: Boolean                            = enabledConfig.get

  val issuerNameConfig: ConfigItem[String, String] = appConfig.item[String]("auth.multifactor.issuer", "name of the multifactor issuer")
  def issuerName: String                           = issuerNameConfig.get

  override def capabilities: Set[AuthCapability.Value] = if (enabled) super.capabilities + AuthCapability.mfa else super.capabilities

  val guard: TotpGuard = new TotpGuard(maxFailures = 5, windowMillis = TimeUnit.MINUTES.toMillis(5), clock = () => System.currentTimeMillis())

  def codeIsValid(secret: String, code: Int): Boolean = TOTPAuthSrv.matchingStep(secret, code, System.currentTimeMillis()).isDefined

  /** TH4-007: at most 5 wrong codes per user in 5 minutes, and a code (its 30-second step, or an
    * earlier one) is accepted once only.
    */
  def checkCode(username: String, secret: String, code: Option[String]): Try[Unit] =
    code.flatMap(c => Try(c.trim.toInt).toOption) match {
      case None => Failure(MultiFactorCodeRequired("MFA code is required"))
      case Some(intCode) =>
        guard.check(username) { () =>
          TOTPAuthSrv.matchingStep(secret, intCode, System.currentTimeMillis())
        }
    }

  override def authenticate(username: String, password: String, organisation: Option[EntityIdOrName], code: Option[String])(implicit
      request: RequestHeader
  ): Try[AuthContext] =
    super.authenticate(username, password, organisation, code).flatMap {
      case authContext if !enabled => Success(authContext)
      case authContext =>
        db.roTransaction(implicit graph => getSecret(username)) match {
          case Some(secret) => checkCode(username, secret, code).map(_ => authContext)
          case None         => Success(authContext)
        }
    }

  def getSecret(username: String)(implicit graph: Graph): Option[String] =
    userSrv.get(EntityIdOrName(username)).headOption.flatMap(_.totpSecret)

  def unsetSecret(username: String)(implicit graph: Graph, authContext: AuthContext): Try[Unit] =
    userSrv
      .get(EntityIdOrName(username))
      .update(_.totpSecret, None)
      .update(_._updatedAt, Some(new Date))
      .update(_._updatedBy, Some(authContext.userId))
      .domainMap(_ => ())
      .getOrFail("User")

  def generateSecret(): String = {
    new Base32().encodeToString(SecureRandomBytes(20))
  }

  def setSecret(username: String)(implicit graph: Graph, authContext: AuthContext): Try[String] =
    setSecret(username, generateSecret())

  def setSecret(username: String, secret: String)(implicit graph: Graph, authContext: AuthContext): Try[String] =
    userSrv
      .get(EntityIdOrName(username))
      .update(_.totpSecret, Some(secret))
      .update(_._updatedAt, Some(new Date))
      .update(_._updatedBy, Some(authContext.userId))
      .domainMap(_ => secret)
      .getOrFail("User")

  def getSecretURI(username: String, secret: String): URI =
    new URI("otpauth", "totp", s"/TheHive:$username", s"secret=$secret&issuer=$issuerName", null)
}

object TOTPAuthSrv {

  /** The 30-second step (previous, current or next) whose code is `code`, if any. */
  def matchingStep(secret: String, code: Int, nowMillis: Long): Option[Long] = {
    val key     = new Base32().decode(secret)
    val signKey = new SecretKeySpec(key, "HmacSHA1")
    val mac     = Mac.getInstance("HmacSHA1")
    mac.init(signKey)
    val timestamp = nowMillis / TimeUnit.SECONDS.toMillis(30)
    (timestamp - 1 to timestamp + 1).find(ts => codeAt(mac, ts) == code)
  }

  def codeAt(mac: Mac, step: Long): Int = {
    val data   = (56 to 0 by -8).map(i => (step >> i).toByte).toArray
    val hash   = mac.doFinal(data)
    val offset = hash(hash.length - 1) & 0xf
    (BigInt(hash.slice(offset, offset + 4)).toInt & 0x7fffffff) % 1000000
  }
}

/** Wrong-code limit and replay protection for TOTP codes, per user, in memory (per node). */
class TotpGuard(maxFailures: Int, windowMillis: Long, clock: () => Long) {
  private val failures = new ConcurrentHashMap[String, Vector[Long]]()
  private val lastStep = new ConcurrentHashMap[String, java.lang.Long]()

  private def recentFailures(username: String, now: Long): Vector[Long] =
    Option(failures.get(username)).getOrElse(Vector.empty).filter(_ > now - windowMillis)

  /** `verify` gives the step the code matched, if it matched. */
  def check(username: String)(verify: () => Option[Long]): Try[Unit] = {
    val now = clock()
    if (recentFailures(username, now).size >= maxFailures)
      Failure(AuthenticationError("Too many wrong MFA codes, try again later"))
    else
      verify() match {
        case Some(step) if Option(lastStep.get(username)).forall(step > _) =>
          lastStep.put(username, step)
          failures.remove(username)
          Success(())
        case matched =>
          failures.compute(username, (_, previous) => Option(previous).getOrElse(Vector.empty).filter(_ > now - windowMillis) :+ now)
          Failure(AuthenticationError(if (matched.isDefined) "This MFA code was already used" else "Invalid MFA code"))
      }
  }
}

@Singleton
class TOTPAuthSrvProvider @Inject() (
    configuration: Configuration,
    appConfig: ApplicationConfig,
    authProviders: immutable.Set[AuthSrvProvider],
    userSrv: UserSrv,
    db: Database
) extends Provider[AuthSrv] {
  override def get(): AuthSrv = new TOTPAuthSrv(configuration, appConfig, authProviders, userSrv, db)
}
