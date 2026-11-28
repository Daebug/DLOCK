package io.github.daebug.dlock.android

import android.app.Activity
import android.os.Bundle
import android.os.Parcelable
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.view.ViewGroup
import android.view.autofill.AutofillManager
import android.view.inputmethod.EditorInfo
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ListView
import android.widget.TextView
import android.widget.Toast
import org.json.JSONException
import java.nio.CharBuffer
import java.util.concurrent.Executors

/**
 * The small screen autofill opens (over the app being filled). Depending on [EXTRA_MODE]:
 * - [MODE_UNLOCK]: unlock (master password or fingerprint), then show the matching entries;
 * - [MODE_FILL]: send the picked entry's values (invisible when the vault is already unlocked);
 * - [MODE_CHOOSE]: "Choose from DLOCK…", a searchable list of all entries, with "Remember for
 *   this app".
 * If the vault is locked, it asks to unlock first in every mode. Protected like DLOCK's other
 * screens (no screenshots, not autofilled itself).
 */
class AutofillActivity : Activity() {
  private lateinit var target: AutofillTarget
  private lateinit var mode: String
  private var entryId: String? = null
  private val fingerprint by lazy { QuickUnlock(applicationContext) }

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    ScreenProtection.protect(this)
    val parsedTarget = AutofillTarget.from(intent)
    val parsedMode = intent.getStringExtra(EXTRA_MODE)
    if (parsedTarget == null || parsedMode == null) return cancel()
    target = parsedTarget
    mode = parsedMode
    entryId = intent.getStringExtra(EXTRA_ENTRY_ID)
    try {
      NativeVault.init(dataDir.absolutePath)
      VaultLifecycle.install(this)
      if (NativeVault.isUnlocked()) proceed() else showUnlock()
    } catch (e: IllegalStateException) {
      giveUp(e.message)
    }
  }

  /** The vault is unlocked: do what this screen was opened for. */
  private fun proceed() {
    try {
      when (mode) {
        MODE_UNLOCK -> finishWith(AutofillResponses.suggestions(this, target))
        MODE_FILL -> fill(entryId ?: return cancel())
        MODE_CHOOSE -> showChooser()
        else -> cancel()
      }
    } catch (e: IllegalStateException) {
      giveUp(e.message)
    } catch (e: JSONException) {
      giveUp(null)
    }
  }

  private fun fill(id: String) {
    val values = FillValues.from(NativeVault.autofillValues(id))
    val dataset = AutofillResponses.filled(this, target, values)
      ?: return giveUp("This entry has nothing to fill here (no 2FA code).")
    // A login page without a code field: the code is likely asked for on the next page.
    if (values.otp != null && target.otp == null) CodeNotifier.copyCode(this, values.title, values.otp)
    finishWith(dataset)
  }

  // --- Unlock ---

  private fun showUnlock() {
    setContentView(R.layout.dlock_autofill_unlock)
    findViewById<TextView>(R.id.dlock_unlock_place).text = "to fill ${AutofillResponses.place(target)}"
    val password = findViewById<EditText>(R.id.dlock_password)
    password.setOnEditorActionListener { _, actionId, _ ->
      (actionId == EditorInfo.IME_ACTION_DONE).also { if (it) unlockWithPassword() }
    }
    findViewById<Button>(R.id.dlock_unlock).setOnClickListener { unlockWithPassword() }
    findViewById<Button>(R.id.dlock_fingerprint).setOnClickListener { unlockWithFingerprint() }
    findViewById<Button>(R.id.dlock_cancel).setOnClickListener { cancel() }
    if (showFingerprintButton()) unlockWithFingerprint() else password.requestFocus()
  }

  private fun showFingerprintButton(): Boolean {
    val ready = fingerprint.state() == QuickUnlockState.READY
    findViewById<Button>(R.id.dlock_fingerprint).visibility = if (ready) View.VISIBLE else View.GONE
    return ready
  }

  private fun unlockWithPassword() {
    val field = findViewById<EditText>(R.id.dlock_password)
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
      runOnUiThread {
        if (isFinishing) return@runOnUiThread
        setBusy(false)
        if (problem != null) return@runOnUiThread showError(problem)
        // Restarts fingerprint unlock's N days (or re-arms it after a reboot); then continue.
        fingerprint.afterMasterUnlock(this) { outcome ->
          runOnUiThread {
            if (outcome is QuickUnlock.Outcome.Failed) Toast.makeText(this, outcome.message, Toast.LENGTH_LONG).show()
            if (!isFinishing) proceed()
          }
        }
      }
    }
  }

  private fun unlockWithFingerprint() {
    setBusy(true)
    fingerprint.unlock(this) { outcome ->
      runOnUiThread {
        if (isFinishing) return@runOnUiThread
        setBusy(false)
        when (outcome) {
          QuickUnlock.Outcome.Done -> proceed()
          QuickUnlock.Outcome.Cancelled -> findViewById<EditText>(R.id.dlock_password).requestFocus()
          is QuickUnlock.Outcome.Failed -> {
            showError(outcome.message)
            showFingerprintButton()
          }
        }
      }
    }
  }

  private fun setBusy(busy: Boolean) {
    findViewById<Button>(R.id.dlock_unlock)?.let {
      it.isEnabled = !busy
      it.text = if (busy) "Unlocking…" else "Unlock"
    }
    findViewById<Button>(R.id.dlock_fingerprint)?.isEnabled = !busy
    if (busy) findViewById<TextView>(R.id.dlock_error)?.visibility = View.GONE
  }

  private fun showError(message: String) {
    findViewById<TextView>(R.id.dlock_error).apply {
      text = message
      visibility = View.VISIBLE
    }
  }

  // --- Choose from DLOCK ---

  private fun showChooser() {
    setContentView(R.layout.dlock_autofill_choose)
    val all = AutofillChoice.listFrom(NativeVault.autofillChooser())
    val adapter = ChoiceAdapter()
    val list = findViewById<ListView>(R.id.dlock_list)
    list.adapter = adapter
    list.emptyView = findViewById(R.id.dlock_empty)

    // Only apps can be remembered; websites match by the entry's URL.
    val isApp = !NativeVault.isBrowser(target.packageName)
    val remember = findViewById<CheckBox>(R.id.dlock_remember)
    remember.visibility = if (isApp) View.VISIBLE else View.GONE
    remember.text = "Remember for this app (${target.packageName})"

    fun show(query: String) {
      val words = query.trim().lowercase()
      adapter.items = all.filter { words.isEmpty() || it.title.lowercase().contains(words) || it.username.lowercase().contains(words) }
    }
    show("")
    findViewById<EditText>(R.id.dlock_search).addTextChangedListener(object : TextWatcher {
      override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
      override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
      override fun afterTextChanged(s: Editable?) = show(s?.toString().orEmpty())
    })
    list.setOnItemClickListener { _, _, position, _ -> pick(adapter.items[position], isApp && remember.isChecked) }
    findViewById<Button>(R.id.dlock_cancel).setOnClickListener { cancel() }
  }

  private fun pick(choice: AutofillChoice, rememberApp: Boolean) {
    if (!rememberApp) return proceedWith(choice.id)
    findViewById<ListView>(R.id.dlock_list).isEnabled = false
    worker.execute {
      // Saving the vault takes about a second (it is encrypted again).
      val problem = try {
        NativeVault.rememberApp(choice.id, target.packageName)
        null
      } catch (e: IllegalStateException) {
        e.message
      }
      runOnUiThread {
        if (isFinishing) return@runOnUiThread
        if (problem != null) Toast.makeText(this, "Couldn't remember the app: $problem", Toast.LENGTH_LONG).show()
        proceedWith(choice.id)
      }
    }
  }

  private fun proceedWith(id: String) {
    entryId = id
    mode = MODE_FILL
    proceed()
  }

  private inner class ChoiceAdapter : BaseAdapter() {
    var items: List<AutofillChoice> = emptyList()
      set(value) {
        field = value
        notifyDataSetChanged()
      }

    override fun getCount() = items.size
    override fun getItem(position: Int) = items[position]
    override fun getItemId(position: Int) = position.toLong()

    override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
      val view = convertView ?: layoutInflater.inflate(android.R.layout.simple_list_item_2, parent, false)
      val item = items[position]
      view.findViewById<TextView>(android.R.id.text1).text = item.title.ifEmpty { "(no title)" }
      view.findViewById<TextView>(android.R.id.text2).text = item.username
      return view
    }
  }

  // --- Finishing ---

  private fun finishWith(result: Parcelable) {
    setResult(RESULT_OK, android.content.Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, result))
    finish()
  }

  private fun cancel() {
    setResult(RESULT_CANCELED)
    finish()
  }

  private fun giveUp(message: String?) {
    Toast.makeText(this, message ?: "DLOCK couldn't fill this.", Toast.LENGTH_LONG).show()
    cancel()
  }

  companion object {
    const val EXTRA_MODE = "dlock.mode"
    const val EXTRA_ENTRY_ID = "dlock.entry"
    const val MODE_UNLOCK = "unlock"
    const val MODE_FILL = "fill"
    const val MODE_CHOOSE = "choose"

    /** Unlocking (Argon2) and saving take about a second: never on the main thread. */
    private val worker = Executors.newSingleThreadExecutor()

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
