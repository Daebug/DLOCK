package io.github.daebug.dlock.android

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.util.Log
import android.view.autofill.AutofillManager
import android.webkit.WebView
import app.tauri.annotation.Command
import app.tauri.annotation.Permission
import app.tauri.annotation.PermissionCallback
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin

/**
 * DLOCK's Android plugin. Tauri creates it when the app starts and calls [load] once the
 * WebView (DLOCK's UI) exists. Its commands are called from the UI (`src/androidPlugin.ts`); the
 * master password never passes through them.
 */
@TauriPlugin(
  permissions = [
    Permission(strings = [Manifest.permission.POST_NOTIFICATIONS], alias = "notifications"),
    Permission(strings = [Manifest.permission.ACCESS_LOCAL_NETWORK], alias = "localNetwork"),
  ]
)
class DlockPlugin(private val activity: Activity) : Plugin(activity) {
  private val fingerprintUnlock by lazy { QuickUnlock(activity.applicationContext) }

  override fun load(webView: WebView) {
    ScreenProtection.install(activity)
    try {
      // Tauri has already opened the session for this folder; this checks Kotlin uses the same one.
      NativeVault.init(activity.dataDir.absolutePath)
    } catch (e: IllegalStateException) {
      Log.e(TAG, e.message ?: "vault setup failed")
      return
    }
    activity.runOnUiThread { VaultLifecycle.install(activity) }
  }

  /**
   * `{ state: "off" | "unavailable" | "needsMasterPassword" | "ready", biometric: boolean }`;
   * `biometric` says whether a strong fingerprint is set up on the phone.
   */
  @Command
  fun quickUnlockStatus(invoke: Invoke) {
    try {
      invoke.resolve(JSObject().apply {
        put("state", fingerprintUnlock.state().jsName)
        put("biometric", fingerprintUnlock.biometricReady())
      })
    } catch (e: IllegalStateException) {
      invoke.reject(e.message ?: "Couldn't check fingerprint unlock.")
    }
  }

  /** Fingerprint → unlock. `{ done: false }` if the user chose the master password instead. */
  @Command
  fun quickUnlock(invoke: Invoke) = onMainThread(invoke) { fingerprintUnlock.unlock(activity, it) }

  /** Encrypts the unlocked vault's master password behind a fingerprint. */
  @Command
  fun enableQuickUnlock(invoke: Invoke) = onMainThread(invoke) { fingerprintUnlock.arm(activity, it) }

  @Command
  fun disableQuickUnlock(invoke: Invoke) {
    fingerprintUnlock.disable()
    invoke.resolve(JSObject().apply { put("done", true) })
  }

  /** Call after every master-password unlock: restarts the N days or re-arms after a reboot. */
  @Command
  fun afterMasterUnlock(invoke: Invoke) = onMainThread(invoke) { fingerprintUnlock.afterMasterUnlock(activity, it) }

  /** `{ enabled, notifications }`: DLOCK is the autofill service; it may show notifications. */
  @Command
  fun autofillStatus(invoke: Invoke) = invoke.resolve(autofillStatusObject())

  /** Opens Android's "Autofill service" choice with DLOCK suggested. */
  @Command
  fun openAutofillSettings(invoke: Invoke) {
    val choose = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:${activity.packageName}"))
    try {
      activity.startActivity(choose)
    } catch (e: ActivityNotFoundException) {
      // Some phones lack that screen: open Settings, where it is under Passwords / Autofill.
      activity.startActivity(Intent(Settings.ACTION_SETTINGS))
    }
    invoke.resolve()
  }

  /** `{ supported }`: this Android can use DLOCK's passkeys (Android 14+). */
  @Command
  fun passkeyStatus(invoke: Invoke) =
    invoke.resolve(JSObject().apply { put("supported", Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) })

  /**
   * Opens Android's "Passwords, passkeys & accounts" settings, where DLOCK is turned on as a
   * passkey provider (Android 14+).
   */
  @Command
  fun openPasskeySettings(invoke: Invoke) {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return invoke.reject("Passkeys need Android 14 or newer.")
    try {
      androidx.credentials.CredentialManager.create(activity).createSettingsPendingIntent().send()
    } catch (e: android.app.PendingIntent.CanceledException) {
      activity.startActivity(Intent(Settings.ACTION_SETTINGS))
    }
    invoke.resolve()
  }

  /**
   * Asks for permission to show notifications (Android 13+). If notifications were turned off in
   * Android's settings instead, opens DLOCK's notification settings. Answers with [autofillStatus].
   */
  @Command
  fun requestNotifications(invoke: Invoke) {
    val needsPermission = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
      activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
    if (needsPermission) return requestPermissionForAlias("notifications", invoke, "notificationsAnswered")
    if (!CodeNotifier.notificationsAllowed(activity)) {
      activity.startActivity(
        Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, activity.packageName)
      )
    }
    invoke.resolve(autofillStatusObject())
  }

  @PermissionCallback
  private fun notificationsAnswered(invoke: Invoke) = invoke.resolve(autofillStatusObject())

  /**
   * `{ granted }`: whether DLOCK may connect to devices on the local network (Wi-Fi sync). Android
   * 17+ (API 37) asks the user once; older versions allow it without asking.
   */
  @Command
  fun requestLocalNetwork(invoke: Invoke) {
    if (Build.VERSION.SDK_INT >= 37 && !localNetworkAllowed()) {
      return requestPermissionForAlias("localNetwork", invoke, "localNetworkAnswered")
    }
    invoke.resolve(JSObject().apply { put("granted", localNetworkAllowed()) })
  }

  @PermissionCallback
  private fun localNetworkAnswered(invoke: Invoke) =
    invoke.resolve(JSObject().apply { put("granted", localNetworkAllowed()) })

  private fun localNetworkAllowed() = Build.VERSION.SDK_INT < 37 ||
    activity.checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED

  private fun autofillStatusObject() = JSObject().apply {
    put("enabled", activity.getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true)
    put("notifications", CodeNotifier.notificationsAllowed(activity))
  }

  /** Runs [action] on the main thread (the fingerprint prompt needs it) and answers the UI. */
  private fun onMainThread(invoke: Invoke, action: ((QuickUnlock.Outcome) -> Unit) -> Unit) {
    activity.runOnUiThread {
      try {
        action { outcome ->
          when (outcome) {
            QuickUnlock.Outcome.Done -> invoke.resolve(JSObject().apply { put("done", true) })
            QuickUnlock.Outcome.Cancelled -> invoke.resolve(JSObject().apply { put("done", false) })
            is QuickUnlock.Outcome.Failed -> invoke.reject(outcome.message)
          }
        }
      } catch (e: IllegalStateException) {
        invoke.reject(e.message ?: "Fingerprint unlock failed.")
      }
    }
  }

  private companion object {
    const val TAG = "DLOCK"
  }
}
