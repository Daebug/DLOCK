package io.github.daebug.dlock.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.util.Log
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import java.util.concurrent.Executors

/**
 * Tells the Rust auto-lock (through [NativeVault]) when DLOCK goes to the background, comes back,
 * and when the phone's screen turns off. Rust decides whether to lock, using the settings.
 */
internal object VaultLifecycle {
  private const val TAG = "DLOCK"
  private var installed = false

  /** Runs the calls off the main thread: one may wait while the vault is being unlocked. */
  private val worker = Executors.newSingleThreadExecutor()

  /** Call on the main thread after [NativeVault.init]; later calls do nothing. */
  fun install(context: Context) {
    if (installed) return
    installed = true

    // "Process" lifecycle: started while any DLOCK screen is visible (the main app or, later, an
    // autofill screen), stopped shortly after the last one goes away.
    ProcessLifecycleOwner.get().lifecycle.addObserver(object : DefaultLifecycleObserver {
      override fun onStart(owner: LifecycleOwner) = report(NativeVault::cameToForeground)
      override fun onStop(owner: LifecycleOwner) = report(NativeVault::wentToBackground)
    })

    val screenOff = object : BroadcastReceiver() {
      override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_SCREEN_OFF) report(NativeVault::screenTurnedOff)
      }
    }
    val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
    val app = context.applicationContext
    // Screen-off is a system broadcast, so it still arrives with RECEIVER_NOT_EXPORTED (Android 13+).
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      app.registerReceiver(screenOff, filter, Context.RECEIVER_NOT_EXPORTED)
    } else {
      app.registerReceiver(screenOff, filter)
    }
  }

  private fun report(call: () -> Unit) {
    worker.execute {
      try {
        call()
      } catch (e: IllegalStateException) {
        Log.e(TAG, e.message ?: "auto-lock update failed")
      }
    }
  }
}
