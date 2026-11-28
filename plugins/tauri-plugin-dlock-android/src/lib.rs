//! DLOCK's Android-only native parts, written in Kotlin (`android/`). On Windows the plugin does
//! nothing.

use tauri::Runtime;
use tauri::plugin::{Builder, TauriPlugin};

/// Package and class of the Kotlin plugin in `android/`.
#[cfg(target_os = "android")]
const ANDROID_PACKAGE: &str = "io.github.daebug.dlock.android";
#[cfg(target_os = "android")]
const ANDROID_CLASS: &str = "DlockPlugin";

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("dlock-android")
        .setup(|_app, _api| {
            #[cfg(target_os = "android")]
            _api.register_android_plugin(ANDROID_PACKAGE, ANDROID_CLASS)?;
            Ok(())
        })
        .build()
}
