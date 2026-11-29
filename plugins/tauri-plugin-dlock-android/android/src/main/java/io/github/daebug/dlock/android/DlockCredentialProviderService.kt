package io.github.daebug.dlock.android

import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest

/**
 * DLOCK as a passkey provider for Android's Credential Manager (Android 14+). Android calls it when
 * a website in a browser wants to create or use a passkey; it only answers with entries that open
 * [PasskeyActivity], where the user confirms and Rust does the work. Only Android itself can bind
 * to it (`BIND_CREDENTIAL_PROVIDER_SERVICE`).
 */
@RequiresApi(34)
class DlockCredentialProviderService : CredentialProviderService() {
  override fun onBeginCreateCredentialRequest(
    request: BeginCreateCredentialRequest,
    cancellationSignal: CancellationSignal,
    callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
  ) {
    val caller = request.callingAppInfo
    if (request !is BeginCreatePublicKeyCredentialRequest || caller == null || Passkeys.origin(this, caller) == null) {
      return callback.onError(CreateCredentialUnknownException(ONLY_BROWSERS))
    }
    val entry = CreateEntry("DLOCK", Passkeys.pendingIntent(this, PasskeyActivity.MODE_CREATE, null))
    callback.onResult(BeginCreateCredentialResponse(createEntries = listOf(entry)))
  }

  override fun onBeginGetCredentialRequest(
    request: BeginGetCredentialRequest,
    cancellationSignal: CancellationSignal,
    callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
  ) {
    // Apps and unlisted callers get nothing (not even an unlock button).
    if (request.callingAppInfo?.let { Passkeys.origin(this, it) } == null) {
      return callback.onResult(BeginGetCredentialResponse())
    }
    try {
      NativeVault.init(dataDir.absolutePath)
      val response = if (NativeVault.isUnlocked()) {
        BeginGetCredentialResponse(credentialEntries = Passkeys.entries(this, request))
      } else {
        val unlock = AuthenticationAction("Unlock DLOCK", Passkeys.pendingIntent(this, PasskeyActivity.MODE_UNLOCK, null))
        BeginGetCredentialResponse(authenticationActions = listOf(unlock))
      }
      callback.onResult(response)
    } catch (e: IllegalStateException) {
      callback.onError(GetCredentialUnknownException(e.message))
    }
  }

  override fun onClearCredentialStateRequest(
    request: ProviderClearCredentialStateRequest,
    cancellationSignal: CancellationSignal,
    callback: OutcomeReceiver<Void?, ClearCredentialException>,
  ) {
    // DLOCK keeps no sign-in state per website.
    callback.onResult(null)
  }

  private companion object {
    const val ONLY_BROWSERS = "DLOCK's passkeys work for websites in supported browsers only."
  }
}
