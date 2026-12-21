package org.thp.thehive.controllers.v0

import play.api.libs.json._

/** TH4-008: organisation configuration can hold webhook bearer tokens, proxy passwords and API
  * keys. Any member of the organisation could read them; now only members allowed to change the
  * configuration (manageConfig) see their values, the others see a mask.
  */
object SecretRedaction {
  val mask: JsString = JsString("********")
  private val secretKey =
    "(?i).*(password|passwd|secret|token|apikey|api_key|privatekey|private_key|credential|bearer|authorization|^key|^auth)$".r

  def isSecretKey(key: String): Boolean = secretKey.pattern.matcher(key).matches()

  def redact(value: JsValue): JsValue =
    value match {
      case JsObject(fields) =>
        JsObject(fields.map {
          case (k, JsNull)                => k -> JsNull
          case (k, _) if isSecretKey(k)   => k -> mask
          case (k, v)                     => k -> redact(v)
        })
      case JsArray(values) => JsArray(values.map(redact))
      case other           => other
    }

  /** The value of the configuration item named `path`: masked as a whole when its last key is a secret. */
  def redactItem(path: String, value: JsValue): JsValue =
    if (value != JsNull && path.split('.').lastOption.exists(isSecretKey)) mask else redact(value)
}
