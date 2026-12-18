package io.github.daebug.dlock.android

import android.content.Context
import android.content.pm.PackageManager
import org.json.JSONObject

/**
 * The browsers whose reported website DLOCK trusts. Any app can put a website's name on its own
 * screen, and any app can be installed under a browser's package name where that browser isn't
 * installed, so a website name only counts from a package signed with a certificate on Google's
 * list of privileged browsers (bundled in DLOCK; passkeys use the same list). Rust's own browser
 * list must also include the package.
 */
internal object Browsers {
  /** Google's list of browsers allowed to tell which website asks (assets, refreshed with DLOCK). */
  private const val ALLOWLIST = "passkey_privileged_browsers.json"
  private const val FINGERPRINT_BYTES = 32

  @Volatile private var allowlist: String? = null

  /** Package name → SHA-256 fingerprints of its signing certificates, read once from the list. */
  @Volatile private var certificates: Map<String, List<ByteArray>>? = null

  /** The list's JSON text, as Credential Manager's `CallingAppInfo.getOrigin` wants it. */
  fun allowlist(context: Context): String =
    allowlist ?: context.assets.open(ALLOWLIST).bufferedReader().use { it.readText() }.also { allowlist = it }

  /** [webDomain], if [packageName] is a browser on the list and signed with its certificate; else null. */
  fun verifiedWebDomain(context: Context, packageName: String, webDomain: String?): String? {
    if (webDomain == null) return null
    val known = (certificates ?: certificatesFrom(allowlist(context)).also { certificates = it })[packageName]
      ?: return null
    val packages = context.packageManager
    return webDomain.takeIf { known.any { packages.hasSigningCertificate(packageName, it, PackageManager.CERT_INPUT_SHA256) } }
  }

  private fun certificatesFrom(json: String): Map<String, List<ByteArray>> {
    val apps = JSONObject(json).getJSONArray("apps")
    val result = HashMap<String, MutableList<ByteArray>>()
    for (i in 0 until apps.length()) {
      val app = apps.getJSONObject(i)
      if (app.optString("type") != "android") continue
      val info = app.getJSONObject("info")
      val signatures = info.getJSONArray("signatures")
      val list = result.getOrPut(info.getString("package_name")) { ArrayList() }
      for (j in 0 until signatures.length()) {
        fingerprint(signatures.getJSONObject(j).getString("cert_fingerprint_sha256"))?.let(list::add)
      }
    }
    return result
  }

  /** `"F0:FD:…"` (32 bytes as hex pairs, colons between) as bytes; null for anything else. */
  fun fingerprint(text: String): ByteArray? {
    val pairs = text.trim().split(':')
    if (pairs.size != FINGERPRINT_BYTES || pairs.any { it.length != 2 || !it.all(::isHexDigit) }) return null
    return ByteArray(FINGERPRINT_BYTES) { pairs[it].toInt(16).toByte() }
  }

  private fun isHexDigit(c: Char) = c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F'
}
