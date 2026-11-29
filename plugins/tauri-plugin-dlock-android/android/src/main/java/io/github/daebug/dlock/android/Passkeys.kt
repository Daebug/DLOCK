package io.github.daebug.dlock.android

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.util.Base64
import androidx.annotation.RequiresApi
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.PublicKeyCredentialEntry
import org.json.JSONArray
import java.util.concurrent.atomic.AtomicInteger

/**
 * Passkey helpers shared by [DlockCredentialProviderService] and [PasskeyActivity] (Android 14+).
 * Only websites in privileged browsers (Google's list, bundled in DLOCK) may use DLOCK's passkeys:
 * apps are refused, so no app can pretend to be a website.
 */
@RequiresApi(34)
internal object Passkeys {
  /** Google's list of browsers allowed to tell which website asks (assets, refreshed with DLOCK). */
  private const val ALLOWLIST = "passkey_privileged_browsers.json"

  @Volatile private var allowlist: String? = null

  /** Unique request codes: Android keeps one PendingIntent per code. */
  private val requestCodes = AtomicInteger(0)

  /**
   * The website asking, if the caller is a browser on Google's list (Chrome, Brave…); `null` for
   * apps and for anything else that sets an origin.
   */
  fun origin(context: Context, caller: CallingAppInfo): String? {
    val list = allowlist ?: context.assets.open(ALLOWLIST).bufferedReader().use { it.readText() }.also { allowlist = it }
    return try {
      caller.getOrigin(list)?.trimEnd('/')
    } catch (e: IllegalStateException) {
      null
    } catch (e: IllegalArgumentException) {
      null
    }
  }

  /** The browser's client-data hash as base64url for Rust ("" when it sent none). */
  fun encodeHash(hash: ByteArray?): String =
    hash?.let { Base64.encodeToString(it, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP) } ?: ""

  /** One choice per matching passkey for every passkey option of the request (vault unlocked). */
  fun entries(context: Context, request: BeginGetCredentialRequest): List<CredentialEntry> {
    val origin = request.callingAppInfo?.let { origin(context, it) } ?: return emptyList()
    return request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>().flatMap { option ->
      PasskeyChoice.listFrom(NativeVault.passkeyMatches(option.requestJson, origin)).map { choice ->
        val intent = pendingIntent(context, PasskeyActivity.MODE_GET, choice.entryId)
        PublicKeyCredentialEntry.Builder(context, choice.username.ifEmpty { choice.title }, intent, option)
          .setDisplayName(choice.title)
          .build()
      }
    }
  }

  /** Opens [PasskeyActivity]; Android adds the full request to the intent (so it must be mutable). */
  fun pendingIntent(context: Context, mode: String, entryId: String?): PendingIntent {
    val intent = Intent(context, PasskeyActivity::class.java)
      .putExtra(PasskeyActivity.EXTRA_MODE, mode)
      .putExtra(PasskeyActivity.EXTRA_ENTRY_ID, entryId)
    return PendingIntent.getActivity(
      context,
      requestCodes.incrementAndGet(),
      intent,
      PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )
  }
}

/** A passkey offered for a sign-in, as Rust lists it (no secrets). */
internal data class PasskeyChoice(val entryId: String, val title: String, val username: String) {
  companion object {
    fun listFrom(json: String): List<PasskeyChoice> {
      val array = JSONArray(json)
      return (0 until array.length()).map { i ->
        val item = array.getJSONObject(i)
        PasskeyChoice(item.getString("entryId"), item.optString("title"), item.optString("username"))
      }
    }
  }
}
