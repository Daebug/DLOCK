package io.github.daebug.dlock.android

import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.util.Log
import org.json.JSONException

/**
 * DLOCK's Android autofill service. When an app or website shows a login form, Android asks it
 * what to suggest. It finds the username/password/2FA fields (Rust), then offers "Unlock DLOCK"
 * (vault locked) or the matching entries; values are only sent after the user picks one.
 * Android runs it in DLOCK's process, so it shares the vault session with the app.
 */
class DlockAutofillService : AutofillService() {
  override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
    val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onSuccess(null)
    try {
      val form = AssistParser.parse(this, structure)
      // Never fill DLOCK's own screens (they are also left out of autofill).
      if (form.packageName == packageName) return callback.onSuccess(null)
      NativeVault.init(dataDir.absolutePath)
      VaultLifecycle.install(this)
      val target = AutofillTarget.from(form, NativeVault.classifyFields(form.fieldsJson))
        ?: return callback.onSuccess(null)
      val response = if (NativeVault.isUnlocked()) {
        AutofillResponses.suggestions(this, target)
      } else {
        AutofillResponses.locked(this, target)
      }
      callback.onSuccess(response)
    } catch (e: IllegalStateException) {
      Log.e(TAG, e.message ?: "autofill failed")
      callback.onSuccess(null)
    } catch (e: JSONException) {
      Log.e(TAG, "autofill failed: unexpected answer from the vault")
      callback.onSuccess(null)
    }
  }

  /** DLOCK doesn't ask to save new logins (yet), so Android never calls this. */
  override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
    callback.onSuccess()
  }

  private companion object {
    const val TAG = "DLOCK"
  }
}
