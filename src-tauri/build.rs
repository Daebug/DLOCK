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
        ]),
    ))
    .expect("failed to run tauri-build");
}
