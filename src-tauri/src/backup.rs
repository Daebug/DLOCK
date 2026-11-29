//! Windows: "Back up to a drive…" copies the encrypted vault file to a place the user picks (a USB
//! stick or external drive) and checks the copy: same bytes as the vault file, and it opens with
//! the master password. The copy is a normal KeePass file (KeePassXC / KeePassDX open it).

use std::fs;
use std::path::Path;

use dlock_core::ExposeSecret;
use dlock_core::vault;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::DialogExt;

use crate::commands::VaultState;

/// Opens a save dialog and writes the backup there; returns where, or `None` if the dialog was
/// closed. `today` (from the UI, the local date as `YYYY-MM-DD`) only names the suggested file.
#[tauri::command]
pub async fn backup_to_drive(app: AppHandle, today: String) -> Result<Option<String>, String> {
    if !app.state::<VaultState>().session()?.is_unlocked() {
        return Err("the vault is locked".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let dialog = app
            .dialog()
            .file()
            .set_title("Save a backup of the vault")
            .set_file_name(backup_file_name(&today))
            .add_filter("KeePass vault", &["kdbx"]);
        let dialog = match app.get_webview_window("main") {
            Some(window) => dialog.set_parent(&window),
            None => dialog,
        };
        let Some(chosen) = dialog.blocking_save_file() else {
            return Ok(None);
        };
        let target = chosen.into_path().map_err(|_| "DLOCK can only save the backup to a folder or drive".to_string())?;
        let state = app.state::<VaultState>();
        let session = state.session()?;
        let password = session.master_password().map_err(|err| err.to_string())?;
        write_backup(session.path(), &target, password.expose_secret())?;
        Ok(Some(target.display().to_string()))
    })
    .await
    .map_err(|_| "internal error: the task stopped unexpectedly".to_string())?
}

/// `DLOCK-backup-2026-11-29.kdbx`, or without the date if `today` isn't a `YYYY-MM-DD` date.
fn backup_file_name(today: &str) -> String {
    let is_date = today.len() == 10
        && today.char_indices().all(|(i, c)| if i == 4 || i == 7 { c == '-' } else { c.is_ascii_digit() });
    if is_date { format!("DLOCK-backup-{today}.kdbx") } else { "DLOCK-backup.kdbx".to_string() }
}

/// Copies the vault file to `target` and checks the copy byte for byte and by opening it.
fn write_backup(vault_path: &Path, target: &Path, password: &str) -> Result<(), String> {
    if target == vault_path {
        return Err("Choose another place than the vault itself.".to_string());
    }
    let bytes = fs::read(vault_path).map_err(|err| err.to_string())?;
    fs::write(target, &bytes).map_err(|err| format!("The backup couldn't be written: {err}"))?;
    let written = fs::read(target).map_err(|err| format!("The backup couldn't be read back: {err}"))?;
    if written != bytes || vault::open(&mut &written[..], password).is_err() {
        return Err("The backup on the drive is damaged; try another drive.".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use dlock_core::SecretString;
    use dlock_core::session::Session;
    use dlock_core::vault::KdfParams;

    use super::*;

    #[test]
    fn backup_file_name_uses_only_a_real_date() {
        assert_eq!(backup_file_name("2026-11-29"), "DLOCK-backup-2026-11-29.kdbx");
        assert_eq!(backup_file_name("../evil.kdbx"), "DLOCK-backup.kdbx");
        assert_eq!(backup_file_name("2026/11/29"), "DLOCK-backup.kdbx");
    }

    #[test]
    fn the_backup_is_checked_and_opens() {
        let dir = std::env::temp_dir().join("dlock-app-tests").join("backup");
        if dir.exists() {
            fs::remove_dir_all(&dir).expect("clear test folder");
        }
        fs::create_dir_all(&dir).expect("create test folder");
        let vault_path = dir.join("vault.kdbx");
        let kdf = KdfParams { iterations: 1, memory_bytes: 1024 * 1024, parallelism: 1 };
        Session::create(&vault_path, SecretString::from("Test123!"), &kdf).expect("create vault");

        let target = dir.join("DLOCK-backup-2026-11-29.kdbx");
        write_backup(&vault_path, &target, "Test123!").expect("backup");
        assert_eq!(fs::read(&target).unwrap(), fs::read(&vault_path).unwrap());
        assert!(write_backup(&vault_path, &target, "Wrong1!").is_err(), "a copy that doesn't open is reported");
        assert!(write_backup(&vault_path, &vault_path, "Test123!").is_err(), "never onto the vault itself");
    }
}
