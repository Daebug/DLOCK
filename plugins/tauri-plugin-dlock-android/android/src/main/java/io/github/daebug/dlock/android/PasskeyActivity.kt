package io.github.daebug.dlock.android

import android.app.Activity
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Bundle
import android.os.CancellationSignal
import android.widget.Toast
import androidx.annotation.RequiresApi
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.PendingIntentHandler

/**
 * The screen a passkey entry opens (Android 14+), over the browser. Depending on [EXTRA_MODE]:
 * - [MODE_UNLOCK]: unlock DLOCK, then list the matching passkeys;
 * - [MODE_CREATE]: save a new passkey for the website;
 * - [MODE_GET]: sign in with the chosen passkey ([EXTRA_ENTRY_ID]).
 * Creating and signing in always need the user: the fingerprint (or screen lock) prompt, or an
 * unlock done right here. Protected like DLOCK's other screens.
 */
@RequiresApi(34)
class PasskeyActivity : Activity() {
  private lateinit var mode: String

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    ScreenProtection.protect(this)
    mode = intent.getStringExtra(EXTRA_MODE) ?: return finishCancelled()
    try {
      NativeVault.init(dataDir.absolutePath)
      VaultLifecycle.install(this)
      if (NativeVault.isUnlocked()) {
        proceed(justUnlocked = false)
      } else {
        UnlockCard(this, onUnlocked = { proceed(justUnlocked = true) }, onCancel = ::finishCancelled)
          .show(if (mode == MODE_CREATE) "to save a passkey" else "to use a passkey")
      }
    } catch (e: IllegalStateException) {
      fail(e.message)
    }
  }

  /** The vault is unlocked. An unlock done on this screen already proves it's the user. */
  private fun proceed(justUnlocked: Boolean) {
    when (mode) {
      MODE_UNLOCK -> listPasskeys()
      MODE_CREATE -> confirmUser(justUnlocked, "Save a passkey in DLOCK") { create() }
      MODE_GET -> confirmUser(justUnlocked, "Sign in with a DLOCK passkey") { signIn() }
      else -> finishCancelled()
    }
  }

  private fun listPasskeys() {
    val request = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent) ?: return finishCancelled()
    val result = Intent()
    try {
      PendingIntentHandler.setBeginGetCredentialResponse(
        result,
        BeginGetCredentialResponse(credentialEntries = Passkeys.entries(this, request)),
      )
    } catch (e: IllegalStateException) {
      return fail(e.message)
    }
    setResult(RESULT_OK, result)
    finish()
  }

  private fun create() {
    val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: return finishCancelled()
    val publicKey = request.callingRequest as? CreatePublicKeyCredentialRequest ?: return finishCancelled()
    val origin = Passkeys.origin(this, request.callingAppInfo) ?: return fail(ONLY_BROWSERS)
    val hash = Passkeys.encodeHash(publicKey.clientDataHash)
    inBackground(
      work = { NativeVault.passkeyRegister(publicKey.requestJson, origin, hash, true) },
      done = { json ->
        val result = Intent()
        PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(json))
        result
      },
      failed = { message ->
        Intent().also { PendingIntentHandler.setCreateCredentialException(it, CreateCredentialUnknownException(message)) }
      },
    )
  }

  private fun signIn() {
    val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return finishCancelled()
    val option = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull()
      ?: return finishCancelled()
    val entryId = intent.getStringExtra(EXTRA_ENTRY_ID) ?: return finishCancelled()
    val origin = Passkeys.origin(this, request.callingAppInfo) ?: return fail(ONLY_BROWSERS)
    val hash = Passkeys.encodeHash(option.clientDataHash)
    inBackground(
      work = { NativeVault.passkeySignIn(entryId, option.requestJson, origin, hash, true) },
      done = { json ->
        val result = Intent()
        PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(json)))
        result
      },
      failed = { message ->
        Intent().also { PendingIntentHandler.setGetCredentialException(it, GetCredentialUnknownException(message)) }
      },
    )
  }

  /**
   * Shows Android's fingerprint (or screen lock) prompt unless the user just unlocked DLOCK here;
   * cancelling gives up the request.
   */
  private fun confirmUser(alreadyConfirmed: Boolean, title: String, then: () -> Unit) {
    if (alreadyConfirmed) return then()
    BiometricPrompt.Builder(this)
      .setTitle(title)
      .setSubtitle("Confirm it's you")
      .setAllowedAuthenticators(
        BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
      )
      .build()
      .authenticate(
        CancellationSignal(),
        mainExecutor,
        object : BiometricPrompt.AuthenticationCallback() {
          override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = then()

          override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = finishCancelled()
        },
      )
  }

  /** Runs the slow Rust part (saving the vault, signing) off the main thread, then answers. */
  private fun inBackground(work: () -> String, done: (String) -> Intent, failed: (String) -> Intent) {
    UnlockCard.worker.execute {
      val outcome = try {
        Result.success(work())
      } catch (e: IllegalStateException) {
        Result.failure(e)
      }
      runOnUiThread {
        if (isFinishing) return@runOnUiThread
        val message = outcome.exceptionOrNull()?.message
        if (message != null) Toast.makeText(this, message, Toast.LENGTH_LONG).show()
        val answer = outcome.fold(done) { failed(message ?: "DLOCK couldn't do this.") }
        setResult(RESULT_OK, answer)
        finish()
      }
    }
  }

  /** The user stopped: tells the browser it was cancelled. */
  private fun finishCancelled() {
    val result = Intent()
    when (mode) {
      MODE_CREATE -> PendingIntentHandler.setCreateCredentialException(result, CreateCredentialCancellationException())
      MODE_GET -> PendingIntentHandler.setGetCredentialException(result, GetCredentialCancellationException())
      else -> return run { setResult(RESULT_CANCELED); finish() }
    }
    setResult(RESULT_OK, result)
    finish()
  }

  private fun fail(message: String?) {
    Toast.makeText(this, message ?: "DLOCK couldn't do this.", Toast.LENGTH_LONG).show()
    val result = Intent()
    when (mode) {
      MODE_CREATE -> PendingIntentHandler.setCreateCredentialException(result, CreateCredentialUnknownException(message))
      MODE_GET -> PendingIntentHandler.setGetCredentialException(result, GetCredentialUnknownException(message))
      else -> return run { setResult(RESULT_CANCELED); finish() }
    }
    setResult(RESULT_OK, result)
    finish()
  }

  companion object {
    const val EXTRA_MODE = "dlock.passkey.mode"
    const val EXTRA_ENTRY_ID = "dlock.passkey.entry"
    const val MODE_UNLOCK = "unlock"
    const val MODE_CREATE = "create"
    const val MODE_GET = "get"
    private const val ONLY_BROWSERS = "DLOCK's passkeys work for websites in supported browsers only."
  }
}
