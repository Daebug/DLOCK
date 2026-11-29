/// Commands the UI may call on this plugin; each is a Kotlin method in `DlockPlugin` (Tauri turns
/// `quick_unlock_status` into `quickUnlockStatus`) and needs its `allow-…` permission.
const COMMANDS: &[&str] = &[
    "quick_unlock_status",
    "quick_unlock",
    "enable_quick_unlock",
    "disable_quick_unlock",
    "after_master_unlock",
    "autofill_status",
    "open_autofill_settings",
    "request_notifications",
    "request_local_network",
    "passkey_status",
    "open_passkey_settings",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).android_path("android").build();
}
