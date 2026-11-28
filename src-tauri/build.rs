fn main() {
    // Listing the app's commands makes each one need an `allow-…` permission in
    // capabilities/default.json, instead of every command being callable by default.
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "vault_status",
            "create_vault",
            "unlock_vault",
            "lock_vault",
            "list_entries",
            "get_entry",
            "reveal_password",
            "create_entry",
            "update_entry",
            "delete_entry",
            "generate_password",
            "copy_field",
        ]),
    ))
    .expect("failed to run tauri-build");
}
