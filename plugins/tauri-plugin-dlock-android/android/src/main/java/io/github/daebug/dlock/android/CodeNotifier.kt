package io.github.daebug.dlock.android

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.widget.Toast
import java.util.concurrent.atomic.AtomicInteger

/**
 * After filling a login whose entry has 2FA but the screen has no code field: copies the current
 * code (marked sensitive, cleared after [CLEAR_AFTER_MS]) and says so in a notification that never
 * shows the code, or in a short message if notifications are off.
 */
internal object CodeNotifier {
  private const val CLEAR_AFTER_MS = 30_000L
  private const val CHANNEL_ID = "dlock_2fa_codes"
  private const val NOTIFICATION_ID = 2001
  /** Each copy gets a number, so only the timer of the latest copy clears the clipboard. */
  private val copies = AtomicInteger()

  fun copyCode(context: Context, entryTitle: String, code: String) {
    val app = context.applicationContext
    val clipboard = app.getSystemService(ClipboardManager::class.java) ?: return
    val clip = ClipData.newPlainText("2FA code", code)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      // Hidden in Android's copy preview and clipboard suggestions.
      clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
    }
    clipboard.setPrimaryClip(clip)
    val copy = copies.incrementAndGet()
    // Android doesn't let DLOCK read the clipboard from the background, so it can't check whether
    // the code is still there; it clears it anyway, like the rest of DLOCK does on Android.
    Handler(Looper.getMainLooper()).postDelayed({
      if (copies.get() == copy) clipboard.clearPrimaryClip()
    }, CLEAR_AFTER_MS)

    val title = entryTitle.ifEmpty { "this login" }
    if (!notify(app, title)) {
      Toast.makeText(app, "2FA code for $title copied", Toast.LENGTH_SHORT).show()
    }
  }

  /** Whether DLOCK may show notifications (asked for in Settings → Autofill on Android 13+). */
  fun notificationsAllowed(context: Context): Boolean {
    val manager = context.getSystemService(NotificationManager::class.java) ?: return false
    val permitted = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
      context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
    return permitted && manager.areNotificationsEnabled()
  }

  private fun notify(context: Context, title: String): Boolean {
    if (!notificationsAllowed(context)) return false
    val manager = context.getSystemService(NotificationManager::class.java) ?: return false
    manager.createNotificationChannel(
      NotificationChannel(CHANNEL_ID, "2FA codes", NotificationManager.IMPORTANCE_DEFAULT).apply {
        description = "Says when DLOCK copied a 2FA code during autofill (the code itself is never shown)."
        lockscreenVisibility = Notification.VISIBILITY_PRIVATE
      }
    )
    // On the lock screen only "2FA code copied" shows, not which login.
    val lockScreenVersion = Notification.Builder(context, CHANNEL_ID)
      .setSmallIcon(R.drawable.dlock_ic_notification)
      .setContentTitle("2FA code copied")
      .build()
    val notification = Notification.Builder(context, CHANNEL_ID)
      .setSmallIcon(R.drawable.dlock_ic_notification)
      .setContentTitle("2FA code copied")
      .setContentText("Paste it to finish signing in to $title.")
      .setVisibility(Notification.VISIBILITY_PRIVATE)
      .setPublicVersion(lockScreenVersion)
      .setTimeoutAfter(CLEAR_AFTER_MS)
      .setAutoCancel(true)
      .setOnlyAlertOnce(true)
      .build()
    manager.notify(NOTIFICATION_ID, notification)
    return true
  }
}
