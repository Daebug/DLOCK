package io.github.daebug.dlock.android

import android.app.Activity
import android.app.Application
import android.os.Bundle
import android.view.View
import android.view.WindowManager

/**
 * Protects every DLOCK screen: no screenshots or screen recording, a blank preview in Recents
 * (FLAG_SECURE), and no autofill service (Google's or any other) reading or offering to save what
 * is typed into DLOCK, such as the master password.
 */
internal object ScreenProtection {
  private var callbacksRegistered = false

  /** Protects [activity] now and every DLOCK activity created after it. Call on any thread. */
  fun install(activity: Activity) {
    activity.runOnUiThread {
      protect(activity)
      if (!callbacksRegistered) {
        activity.application.registerActivityLifecycleCallbacks(ProtectNewActivities)
        callbacksRegistered = true
      }
    }
  }

  /** Call on the UI thread, e.g. from an activity's `onCreate`. */
  fun protect(activity: Activity) {
    activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    // The whole window, including the WebView's form fields, is left out of autofill.
    activity.window.decorView.importantForAutofill =
      View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
  }

  /** Runs after each activity's own `onCreate`, before its first frame is drawn. */
  private object ProtectNewActivities : Application.ActivityLifecycleCallbacks {
    override fun onActivityPostCreated(activity: Activity, savedInstanceState: Bundle?) = protect(activity)
    override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {}
    override fun onActivityStarted(activity: Activity) {}
    override fun onActivityResumed(activity: Activity) {}
    override fun onActivityPaused(activity: Activity) {}
    override fun onActivityStopped(activity: Activity) {}
    override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}
    override fun onActivityDestroyed(activity: Activity) {}
  }
}
