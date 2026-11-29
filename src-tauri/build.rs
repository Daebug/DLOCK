fn main() {
    // Listing the app's commands makes each one need an `allow-…` permission in
    // capabilities/default.json, instead of every command being callable by default.
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "vault_status",
            "create_vault",
            "unlock_vault",
            "lock_vault",
            "note_activity",
            "get_settings",
            "save_settings",
            "list_entries",
            "get_entry",
            "reveal_password",
            "get_otp_code",
            "list_otp_codes",
            "create_entry",
            "update_entry",
            "delete_entry",
            "generate_password",
            "copy_field",
            "decode_qr_image",
            "choose_import_file",
            "preview_import",
            "run_import",
            "cancel_import",
            "import_leftover",
            "delete_import_file",
            // Windows only (browser extension).
            "pending_browser_approval",
            "answer_browser_approval",
            "list_browsers",
            "remove_browser",
            // Windows only (Windows Hello; Android has the same commands in its plugin).
            "quick_unlock_status",
            "quick_unlock",
            "enable_quick_unlock",
            "disable_quick_unlock",
            "after_master_unlock",
            // Windows only (auto-type).
            "auto_type_status",
            "pending_auto_type",
            "cancel_auto_type",
            "auto_type",
        ]),
    ))
    .expect("failed to run tauri-build");
}
