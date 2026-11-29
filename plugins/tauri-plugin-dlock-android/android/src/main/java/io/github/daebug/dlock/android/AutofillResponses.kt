package io.github.daebug.dlock.android

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.os.Build
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicInteger

/** The fields to fill on the asking screen, and which app/website it is. */
internal class AutofillTarget(
  val packageName: String,
  val webDomain: String?,
  val username: AutofillId?,
  val passwords: List<AutofillId>,
  val otp: AutofillId?,
) {
  val allIds: List<AutofillId> get() = listOfNotNull(username) + passwords + listOfNotNull(otp)

  /** A screen with only a 2FA code field (the second step of a login). */
  val onlyCode: Boolean get() = username == null && passwords.isEmpty()

  /** `{"package", "webDomain"}` for [NativeVault.autofillMatches]. */
  fun requestJson(): String =
    JSONObject().put("package", packageName).put("webDomain", webDomain ?: JSONObject.NULL).toString()

  fun putInto(intent: Intent): Intent = intent
    .putExtra(EXTRA_PACKAGE, packageName)
    .putExtra(EXTRA_DOMAIN, webDomain)
    .putExtra(EXTRA_USERNAME, username)
    .putParcelableArrayListExtra(EXTRA_PASSWORDS, ArrayList(passwords))
    .putExtra(EXTRA_OTP, otp)

  companion object {
    private const val EXTRA_PACKAGE = "dlock.package"
    private const val EXTRA_DOMAIN = "dlock.domain"
    private const val EXTRA_USERNAME = "dlock.username"
    private const val EXTRA_PASSWORDS = "dlock.passwords"
    private const val EXTRA_OTP = "dlock.otp"

    /** The target from the form and Rust's answer `{"username", "passwords", "otp"}`; null if nothing to fill. */
    fun from(form: ParsedForm, classifiedJson: String): AutofillTarget? {
      val classified = JSONObject(classifiedJson)
      fun idAt(key: String) = if (classified.isNull(key)) null else form.ids.getOrNull(classified.getInt(key))
      val passwordIndexes = classified.getJSONArray("passwords")
      val passwords = (0 until passwordIndexes.length()).mapNotNull { form.ids.getOrNull(passwordIndexes.getInt(it)) }
      val target = AutofillTarget(form.packageName, form.webDomain, idAt("username"), passwords, idAt("otp"))
      return target.takeIf { it.allIds.isNotEmpty() }
    }

    fun from(intent: Intent): AutofillTarget? {
      val packageName = intent.getStringExtra(EXTRA_PACKAGE) ?: return null
      return AutofillTarget(
        packageName,
        intent.getStringExtra(EXTRA_DOMAIN),
        intent.autofillId(EXTRA_USERNAME),
        intent.autofillIds(EXTRA_PASSWORDS),
        intent.autofillId(EXTRA_OTP),
      )
    }

    private fun Intent.autofillId(key: String): AutofillId? =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        getParcelableExtra(key, AutofillId::class.java)
      } else {
        @Suppress("DEPRECATION")
        getParcelableExtra(key)
      }

    private fun Intent.autofillIds(key: String): List<AutofillId> =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        getParcelableArrayListExtra(key, AutofillId::class.java)
      } else {
        @Suppress("DEPRECATION")
        getParcelableArrayListExtra(key)
      }.orEmpty()
  }
}

/** An entry offered in the autofill list (never with its password). */
internal class AutofillChoice(val id: String, val title: String, val username: String, val hasOtp: Boolean) {
  companion object {
    fun listFrom(json: String): List<AutofillChoice> {
      val array = JSONArray(json)
      return (0 until array.length()).map { index ->
        val item = array.getJSONObject(index)
        AutofillChoice(item.getString("id"), item.getString("title"), item.getString("username"), item.getBoolean("hasOtp"))
      }
    }
  }
}

/** The picked entry's values, only held while filling. */
internal class FillValues(val title: String, val username: String, val password: String, val otp: String?) {
  companion object {
    fun from(json: String): FillValues {
      val item = JSONObject(json)
      return FillValues(
        item.getString("title"),
        item.getString("username"),
        item.getString("password"),
        if (item.isNull("otp")) null else item.getString("otp"),
      )
    }
  }
}

/**
 * Builds what DLOCK answers to an autofill request. Every suggestion needs a tap through
 * [AutofillActivity] before its values are sent, so a password leaves DLOCK only for the entry the
 * user picks.
 */
internal object AutofillResponses {
  /** Most suggestions shown at once; "Choose from DLOCK…" lists the rest. */
  private const val MAX_SUGGESTIONS = 10
  private val requestCodes = AtomicInteger()

  /** Locked vault: one "Unlock DLOCK" item that opens the unlock screen. */
  fun locked(context: Context, target: AutofillTarget): FillResponse = FillResponse.Builder()
    .setAuthentication(
      target.allIds.toTypedArray(),
      authIntent(context, target, AutofillActivity.MODE_UNLOCK, null),
      presentation(context, "Unlock DLOCK", place(target)),
    )
    .build()

  /** Unlocked vault: the matching entries, then "Choose from DLOCK…". */
  fun suggestions(context: Context, target: AutofillTarget): FillResponse {
    val matches = AutofillChoice.listFrom(NativeVault.autofillMatches(target.requestJson()))
      .filter { !target.onlyCode || it.hasOtp }
      .take(MAX_SUGGESTIONS)
    val response = FillResponse.Builder()
    for (match in matches) {
      response.addDataset(
        dataset(context, target, presentation(context, match.title.ifEmpty { "(no title)" }, match.username))
          .setAuthentication(authIntent(context, target, AutofillActivity.MODE_FILL, match.id))
          .build()
      )
    }
    response.addDataset(
      dataset(context, target, presentation(context, "Choose from DLOCK…", null))
        .setAuthentication(authIntent(context, target, AutofillActivity.MODE_CHOOSE, null))
        .build()
    )
    return response.build()
  }

  /** The filled-in values for the picked entry; null if nothing on the screen can take them. */
  fun filled(context: Context, target: AutofillTarget, values: FillValues): Dataset? {
    val builder = Dataset.Builder(presentation(context, values.title, values.username))
    var filled = false
    @Suppress("DEPRECATION") // Dataset.Builder.setField (Android 13+) does the same; this works on 11+.
    fun set(id: AutofillId, text: String) {
      builder.setValue(id, AutofillValue.forText(text))
      filled = true
    }
    target.username?.let { set(it, values.username) }
    target.passwords.forEach { set(it, values.password) }
    if (target.otp != null && values.otp != null) set(target.otp, values.otp)
    return if (filled) builder.build() else null
  }

  /** A suggestion whose values come only after the user picks it (`null` values). */
  @Suppress("DEPRECATION") // Dataset.Builder(Presentations) is Android 13+; this works on 11+.
  private fun dataset(context: Context, target: AutofillTarget, presentation: RemoteViews): Dataset.Builder {
    val builder = Dataset.Builder(presentation)
    target.allIds.forEach { builder.setValue(it, null) }
    return builder
  }

  private fun authIntent(context: Context, target: AutofillTarget, mode: String, entryId: String?): IntentSender {
    val intent = target.putInto(Intent(context, AutofillActivity::class.java))
      .putExtra(AutofillActivity.EXTRA_MODE, mode)
      .putExtra(AutofillActivity.EXTRA_ENTRY_ID, entryId)
    // Mutable so Android can add the screen description; explicit, so only DLOCK can receive it.
    return PendingIntent.getActivity(
      context,
      requestCodes.incrementAndGet(),
      intent,
      PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_CANCEL_CURRENT,
    ).intentSender
  }

  private fun presentation(context: Context, title: String, subtitle: String?): RemoteViews =
    RemoteViews(context.packageName, R.layout.dlock_autofill_item).apply {
      setTextViewText(R.id.dlock_item_title, title)
      setTextViewText(R.id.dlock_item_subtitle, subtitle.orEmpty())
      setViewVisibility(R.id.dlock_item_subtitle, if (subtitle.isNullOrEmpty()) View.GONE else View.VISIBLE)
    }

  /** The website or app the user is filling, for the "Unlock DLOCK" line. */
  fun place(target: AutofillTarget): String = target.webDomain ?: target.packageName
}
