package io.github.daebug.dlock.android

import android.app.Activity
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import java.nio.CharBuffer
import java.util.concurrent.Executors

/**
 * The "Unlock DLOCK" card shown over another app (autofill, passkeys): master password or
 * fingerprint. [onUnlocked] runs on the main thread once the vault is unlocked; [onCancel] when the
 * user gives up.
 */
internal class UnlockCard(
  private val activity: Activity,
  private val onUnlocked: () -> Unit,
  private val onCancel: () -> Unit,
) {
  private val fingerprint by lazy { QuickUnlock(activity.applicationContext) }

  /** Shows the card; [place] says what it's for ("to fill example.com"). */
  fun show(place: String) {
    activity.setContentView(R.layout.dlock_autofill_unlock)
    activity.findViewById<TextView>(R.id.dlock_unlock_place).text = place
    val password = activity.findViewById<EditText>(R.id.dlock_password)
    password.setOnEditorActionListener { _, actionId, _ ->
      (actionId == EditorInfo.IME_ACTION_DONE).also { if (it) unlockWithPassword() }
    }
    activity.findViewById<Button>(R.id.dlock_unlock).setOnClickListener { unlockWithPassword() }
    activity.findViewById<Button>(R.id.dlock_fingerprint).setOnClickListener { unlockWithFingerprint() }
    activity.findViewById<Button>(R.id.dlock_cancel).setOnClickListener { onCancel() }
    if (showFingerprintButton()) unlockWithFingerprint() else password.requestFocus()
  }

  private fun showFingerprintButton(): Boolean {
    val ready = fingerprint.state() == QuickUnlockState.READY
    activity.findViewById<Button>(R.id.dlock_fingerprint).visibility = if (ready) View.VISIBLE else View.GONE
    return ready
  }

  private fun unlockWithPassword() {
    val field = activity.findViewById<EditText>(R.id.dlock_password)
    val password = utf8(field.text)
    field.text.clear()
    if (password.isEmpty()) return
    setBusy(true)
    worker.execute {
      val problem = try {
        NativeVault.unlock(password)
        null
      } catch (e: SecurityException) {
        "Wrong master password."
      } catch (e: IllegalStateException) {
        e.message ?: "Unlock failed."
      }
      activity.runOnUiThread {
        if (activity.isFinishing) return@runOnUiThread
        setBusy(false)
        if (problem != null) return@runOnUiThread showError(problem)
        // Restarts fingerprint unlock's N days (or re-arms it after a reboot); then continue.
        fingerprint.afterMasterUnlock(activity) { outcome ->
          activity.runOnUiThread {
            if (outcome is QuickUnlock.Outcome.Failed) {
              Toast.makeText(activity, outcome.message, Toast.LENGTH_LONG).show()
            }
            if (!activity.isFinishing) onUnlocked()
          }
        }
      }
    }
  }

  private fun unlockWithFingerprint() {
    setBusy(true)
    fingerprint.unlock(activity) { outcome ->
      activity.runOnUiThread {
        if (activity.isFinishing) return@runOnUiThread
        setBusy(false)
        when (outcome) {
          QuickUnlock.Outcome.Done -> onUnlocked()
          QuickUnlock.Outcome.Cancelled -> activity.findViewById<EditText>(R.id.dlock_password).requestFocus()
          is QuickUnlock.Outcome.Failed -> {
            showError(outcome.message)
            showFingerprintButton()
          }
        }
      }
    }
  }

  private fun setBusy(busy: Boolean) {
    activity.findViewById<Button>(R.id.dlock_unlock)?.let {
      it.isEnabled = !busy
      it.text = if (busy) "Unlocking…" else "Unlock"
    }
    activity.findViewById<Button>(R.id.dlock_fingerprint)?.isEnabled = !busy
    if (busy) activity.findViewById<TextView>(R.id.dlock_error)?.visibility = View.GONE
  }

  private fun showError(message: String) {
    activity.findViewById<TextView>(R.id.dlock_error).apply {
      text = message
      visibility = View.VISIBLE
    }
  }

  companion object {
    /** Unlocking (Argon2) and saving take about a second: never on the main thread. */
    val worker = Executors.newSingleThreadExecutor()

    /** The typed text as UTF-8 bytes; the temporary buffer is overwritten. */
    private fun utf8(text: CharSequence): ByteArray {
      val buffer = Charsets.UTF_8.newEncoder().encode(CharBuffer.wrap(text))
      val bytes = ByteArray(buffer.remaining())
      buffer.get(bytes)
      if (buffer.hasArray()) buffer.array().fill(0)
      return bytes
    }
  }
}
