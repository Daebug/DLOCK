//! CSV import and export commands. The file is chosen in a system dialog and read or written here
//! in Rust, so its plaintext never passes through the UI; the UI only gets the preview and the
//! result, which hold no passwords, notes or 2FA secrets. Works on Windows: Android's file picker
//! returns `content://` links instead of paths, and the UI hides Import and Export there.
//!
//! After an import or export the CSV's path (never its contents) is kept in a small reminder file,
//! so DLOCK can warn on every launch while the CSV still exists and delete it when asked.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use dlock_core::export;
use dlock_core::import::{self, CsvData, Field, ImportError, ImportPreview, ImportResult};
use dlock_core::{Database, ExposeSecret};
use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;

use crate::commands::VaultState;

/// The CSV between choosing it and importing it. No `Debug`: it holds the passwords. Dropped (and
/// its memory wiped by the zeroizing allocator) on import, cancel and lock.
pub struct PendingImport {
    path: PathBuf,
    csv: CsvData,
}

pub struct ImportState {
    pending: Mutex<Option<PendingImport>>,
    /// The reminder file holding the path of the last imported CSV.
    reminder: PathBuf,
}

impl ImportState {
    /// `reminder` is the file (in the app's data folder) that remembers the imported CSV's path.
    pub fn new(reminder: PathBuf) -> Self {
        Self {
            pending: Mutex::new(None),
            reminder,
        }
    }

    fn pending(&self) -> Result<MutexGuard<'_, Option<PendingImport>>, String> {
        self.pending.lock().map_err(|_| "internal error: import state is unavailable".to_string())
    }

    /// Forgets the chosen CSV (on cancel and lock).
    pub fn clear(&self) {
        if let Ok(mut pending) = self.pending.lock() {
            *pending = None;
        }
    }
}

/// A chosen CSV: its file name (shown so the user can check it's the right file) and the preview
/// with the column mapping DLOCK detected.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChosenFile {
    file_name: String,
    preview: ImportPreview,
}

/// An imported CSV that still exists.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftoverCsv {
    path: String,
    /// Whether it's in a OneDrive folder, so a copy may also be in the cloud.
    in_one_drive: bool,
}

/// Opens the system file dialog, reads and checks the chosen CSV, and returns its preview.
/// `None` if the user closed the dialog. Replaces any CSV chosen before.
#[tauri::command]
pub async fn choose_import_file(app: AppHandle) -> Result<Option<ChosenFile>, String> {
    if !app.state::<VaultState>().session()?.is_unlocked() {
        return Err("the vault is locked".to_string());
    }
    blocking(move || {
        let dialog = app.dialog().file().set_title("Choose the exported CSV").add_filter("CSV file", &["csv"]);
        // On the desktop the dialog belongs to DLOCK's window, so it stays in front of it.
        #[cfg(desktop)]
        let dialog = match app.get_webview_window("main") {
            Some(window) => dialog.set_parent(&window),
            None => dialog,
        };
        let Some(chosen) = dialog.blocking_pick_file() else {
            return Ok(None);
        };
        let path = chosen
            .into_path()
            .map_err(|_| "DLOCK can only import a file from a folder on this device".to_string())?;
        let csv = read_csv_file(&path)?;

        let vault_state = app.state::<VaultState>();
        let session = vault_state.session()?;
        let vault = session.vault().map_err(|err| err.to_string())?;
        let preview = import::preview(vault, &csv, &csv.detect_mapping()).map_err(|err| err.to_string())?;
        let file_name = path.file_name().map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        *app.state::<ImportState>().pending()? = Some(PendingImport { path, csv });
        Ok(Some(ChosenFile { file_name, preview }))
    })
    .await
}

/// The preview again with the user's column choices (one field per column).
#[tauri::command]
pub async fn preview_import(
    vault_state: State<'_, VaultState>,
    import_state: State<'_, ImportState>,
    mapping: Vec<Field>,
) -> Result<ImportPreview, String> {
    let session = vault_state.session()?;
    let vault = session.vault().map_err(|err| err.to_string())?;
    let pending = import_state.pending()?;
    let pending = pending.as_ref().ok_or(NO_FILE)?;
    import::preview(vault, &pending.csv, &mapping).map_err(|err| err.to_string())
}

/// Imports the chosen CSV with these column choices in one safe-save. On success the CSV's
/// contents are forgotten and its path is remembered for the clean-up warning; on failure nothing
/// is written and it can be tried again.
#[tauri::command]
pub async fn run_import(app: AppHandle, mapping: Vec<Field>) -> Result<ImportResult, String> {
    blocking(move || {
        let vault_state = app.state::<VaultState>();
        let mut session = vault_state.session()?;
        let import_state = app.state::<ImportState>();
        let mut pending = import_state.pending()?;
        let chosen = pending.as_ref().ok_or(NO_FILE)?;
        let result = session
            .edit(|db| import::apply(db, &chosen.csv, &mapping))
            .map_err(|err| err.to_string())?;
        // The import is saved, so it isn't reported as failed if only the reminder can't be
        // written (unlikely: it's in the folder the vault was just saved to). The UI offers to
        // delete the CSV from the same reminder, so then the offer just doesn't appear.
        let _ = remember_csv(&import_state.reminder, &chosen.path);
        *pending = None;
        Ok(result)
    })
    .await
}

/// Forgets the chosen CSV without importing it.
#[tauri::command]
pub async fn cancel_import(state: State<'_, ImportState>) -> Result<(), String> {
    state.clear();
    Ok(())
}

/// The last imported CSV if it still exists (checked on every launch; works while locked). The
/// reminder is dropped once the file is gone.
#[tauri::command]
pub async fn import_leftover(state: State<'_, ImportState>) -> Result<Option<LeftoverCsv>, String> {
    let path =
        leftover_csv(&state.reminder).map_err(|err| format!("could not check for the imported CSV: {err}"))?;
    Ok(path.map(|path| LeftoverCsv {
        in_one_drive: in_one_drive(&path, &one_drive_folders()),
        path: path.display().to_string(),
    }))
}

/// Overwrites the last imported CSV with zeros and deletes it (not to the Recycle Bin). Takes no
/// path from the UI: only the remembered CSV can be deleted.
#[tauri::command]
pub async fn delete_import_file(state: State<'_, ImportState>) -> Result<(), String> {
    delete_leftover_csv(&state.reminder)
}

/// What an export wrote.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedCsv {
    path: String,
    entries: usize,
}

/// Writes every entry (outside Recently Deleted) to an unencrypted CSV with Apple's columns, in a
/// file picked in a save dialog; `None` if the dialog was closed. Asks for the master password
/// again, and is refused while an earlier CSV (imported or exported) is still on the PC, so there
/// is only ever one plaintext file to warn about. `today` (`YYYY-MM-DD`) only names the file.
#[tauri::command]
pub async fn export_csv(app: AppHandle, password: String, today: String) -> Result<Option<ExportedCsv>, String> {
    {
        let vault_state = app.state::<VaultState>();
        let session = vault_state.session()?;
        if session.master_password().map_err(|err| err.to_string())?.expose_secret() != password {
            return Err("Wrong master password.".to_string());
        }
    }
    let reminder = app.state::<ImportState>().reminder.clone();
    if leftover_csv(&reminder).map_err(|err| format!("could not check for an earlier CSV: {err}"))?.is_some() {
        return Err("First delete the CSV file DLOCK is warning about (the red box at the top).".to_string());
    }
    blocking(move || {
        let dialog = app
            .dialog()
            .file()
            .set_title("Save the unencrypted CSV")
            .set_file_name(dated_file_name("DLOCK-export", &today, "csv"))
            .add_filter("CSV file", &["csv"]);
        #[cfg(desktop)]
        let dialog = match app.get_webview_window("main") {
            Some(window) => dialog.set_parent(&window),
            None => dialog,
        };
        let Some(chosen) = dialog.blocking_save_file() else {
            return Ok(None);
        };
        let path = chosen
            .into_path()
            .map_err(|_| "DLOCK can only export to a folder on this device".to_string())?;
        if !is_csv(&path) {
            return Err("Save it as a .csv file, so DLOCK can warn about it and delete it later.".to_string());
        }
        let vault_state = app.state::<VaultState>();
        let session = vault_state.session()?;
        let vault = session.vault().map_err(|err| err.to_string())?;
        // Remembered before writing, so even a half-written file is warned about.
        remember_csv(&reminder, &path).map_err(|err| format!("could not write the CSV file: {err}"))?;
        match write_export(vault, &path) {
            Ok(entries) => Ok(Some(ExportedCsv { path: path.display().to_string(), entries })),
            Err(err) => {
                let _ = delete_leftover_csv(&reminder);
                Err(err)
            }
        }
    })
    .await
}

fn write_export(vault: &Database, path: &Path) -> Result<usize, String> {
    let failed = |err: io::Error| format!("could not write the CSV file: {err}");
    let mut file = fs::File::create(path).map_err(failed)?;
    let entries = export::write_csv(vault, &mut file).map_err(|err| err.to_string())?;
    file.sync_all().map_err(failed)?;
    Ok(entries)
}

/// `DLOCK-export-2026-11-29.csv`, or without the date if `today` isn't a `YYYY-MM-DD` date (so text
/// from the UI never becomes part of a path).
pub(crate) fn dated_file_name(stem: &str, today: &str, extension: &str) -> String {
    let is_date = today.len() == 10
        && today.char_indices().all(|(i, c)| if i == 4 || i == 7 { c == '-' } else { c.is_ascii_digit() });
    if is_date { format!("{stem}-{today}.{extension}") } else { format!("{stem}.{extension}") }
}

fn is_csv(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("csv"))
}

const NO_FILE: &str = "no CSV file is chosen; choose it again";

/// Reads the CSV, refusing files too large to be an export before reading them.
fn read_csv_file(path: &Path) -> Result<CsvData, String> {
    let read_failed = |err: io::Error| format!("could not read the CSV file: {err}");
    if fs::metadata(path).map_err(read_failed)?.len() > import::MAX_CSV_BYTES as u64 {
        return Err(ImportError::TooLarge.to_string());
    }
    let bytes = fs::read(path).map_err(read_failed)?;
    import::read_csv(&bytes).map_err(|err| err.to_string())
}

/// Saves the imported CSV's path in the reminder file. Paths that aren't valid Unicode (very rare
/// on Windows) aren't remembered.
fn remember_csv(reminder: &Path, csv: &Path) -> io::Result<()> {
    match csv.to_str() {
        Some(text) => fs::write(reminder, text),
        None => Ok(()),
    }
}

/// The remembered CSV if it still exists; a reminder for a file that's gone is removed.
fn leftover_csv(reminder: &Path) -> io::Result<Option<PathBuf>> {
    let path = match fs::read_to_string(reminder) {
        Ok(text) => PathBuf::from(text),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if path.try_exists()? {
        return Ok(Some(path));
    }
    fs::remove_file(reminder)?;
    Ok(None)
}

fn delete_leftover_csv(reminder: &Path) -> Result<(), String> {
    let failed = |err: io::Error| format!("could not delete the CSV file: {err}");
    if let Some(path) = leftover_csv(reminder).map_err(failed)? {
        // The reminder only ever holds a CSV DLOCK imported or exported; this guards against it
        // being changed to point at another kind of file.
        if !is_csv(&path) {
            return Err("the remembered file isn't a CSV file, so DLOCK won't delete it".to_string());
        }
        wipe_and_remove(&path).map_err(failed)?;
        fs::remove_file(reminder).map_err(failed)?;
    }
    Ok(())
}

/// Overwrites a file with zeros, flushes it to disk, then deletes it. On SSDs and in synced
/// folders old copies of the data can survive the overwrite; the UI says so.
fn wipe_and_remove(path: &Path) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).open(path)?;
    let zeros = [0u8; 64 * 1024];
    let mut left = file.metadata()?.len();
    while left > 0 {
        let chunk = left.min(zeros.len() as u64) as usize;
        file.write_all(&zeros[..chunk])?;
        left -= chunk as u64;
    }
    file.sync_all()?;
    drop(file);
    fs::remove_file(path)
}

/// The user's OneDrive folders, from the environment variables OneDrive sets on Windows.
fn one_drive_folders() -> Vec<PathBuf> {
    ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]
        .into_iter()
        .filter_map(std::env::var_os)
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .collect()
}

fn in_one_drive(path: &Path, folders: &[PathBuf]) -> bool {
    folders.iter().any(|folder| path.starts_with(folder))
}

/// Runs `work` on a thread meant for blocking work: the file dialog waits for the user, and
/// saving runs Argon2.
async fn blocking<T, F>(work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|_| "internal error: the task stopped unexpectedly".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join("dlock-app-tests").join(name);
        if dir.exists() {
            fs::remove_dir_all(&dir).expect("clear test folder");
        }
        fs::create_dir_all(&dir).expect("create test folder");
        dir
    }

    #[test]
    fn read_csv_file_reads_an_export() {
        let path = test_dir("read_csv").join("export.csv");
        fs::write(&path, "Title,URL,Username,Password\nSite,https://example.com,test@example.com,Test123!\n")
            .expect("write CSV");
        let csv = read_csv_file(&path).expect("read CSV");
        assert_eq!(csv.row_count(), 1);
    }

    #[test]
    fn read_csv_file_refuses_large_files_and_reports_missing_ones() {
        let dir = test_dir("read_csv_errors");
        let large = dir.join("large.csv");
        fs::File::create(&large)
            .and_then(|file| file.set_len(import::MAX_CSV_BYTES as u64 + 1))
            .expect("create large file");
        assert_eq!(read_csv_file(&large).err(), Some(ImportError::TooLarge.to_string()));

        let missing = read_csv_file(&dir.join("missing.csv")).err().expect("error");
        assert!(missing.starts_with("could not read the CSV file: "), "{missing}");
    }

    #[test]
    fn leftover_csv_is_reported_until_it_is_gone() {
        let dir = test_dir("leftover");
        let reminder = dir.join("reminder.txt");
        let csv = dir.join("Passwords.csv");
        assert_eq!(leftover_csv(&reminder).unwrap(), None, "no import yet");

        fs::write(&csv, "Title,Password\nSite,Test123!\n").unwrap();
        remember_csv(&reminder, &csv).unwrap();
        assert_eq!(leftover_csv(&reminder).unwrap(), Some(csv.clone()));

        fs::remove_file(&csv).unwrap();
        assert_eq!(leftover_csv(&reminder).unwrap(), None);
        assert!(!reminder.exists(), "the reminder is dropped once the CSV is gone");
    }

    #[test]
    fn delete_leftover_csv_removes_the_file_and_the_reminder() {
        let dir = test_dir("delete");
        let reminder = dir.join("reminder.txt");
        // Larger than one 64 KiB chunk of zeros; the extension check ignores case.
        let csv = dir.join("Passwords.CSV");
        fs::write(&csv, "Title,Password\nSite,Test123!\n".repeat(10_000)).unwrap();
        remember_csv(&reminder, &csv).unwrap();

        delete_leftover_csv(&reminder).unwrap();

        assert!(!csv.exists());
        assert!(!reminder.exists());
        assert_eq!(delete_leftover_csv(&reminder), Ok(()), "nothing left to delete");
    }

    #[test]
    fn delete_leftover_csv_refuses_other_files() {
        let dir = test_dir("delete_other");
        let reminder = dir.join("reminder.txt");
        let other = dir.join("notes.txt");
        fs::write(&other, "keep me").unwrap();
        remember_csv(&reminder, &other).unwrap();

        assert!(delete_leftover_csv(&reminder).is_err());
        assert_eq!(fs::read_to_string(&other).unwrap(), "keep me");
    }

    #[test]
    fn wipe_and_remove_handles_an_empty_file() {
        let path = test_dir("wipe_empty").join("empty.csv");
        fs::write(&path, "").unwrap();
        wipe_and_remove(&path).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn one_drive_folders_are_detected() {
        let folders = [PathBuf::from(r"C:\Users\test\OneDrive")];
        assert!(in_one_drive(Path::new(r"C:\Users\test\OneDrive\Documents\Passwords.csv"), &folders));
        assert!(!in_one_drive(Path::new(r"C:\Users\test\Downloads\Passwords.csv"), &folders));
        assert!(!in_one_drive(Path::new(r"C:\Users\test\OneDriveBackup\Passwords.csv"), &folders));
        assert!(!in_one_drive(Path::new(r"C:\Users\test\Downloads\Passwords.csv"), &[]));
    }

    #[test]
    fn dated_file_names_use_only_a_real_date() {
        assert_eq!(dated_file_name("DLOCK-export", "2026-11-30", "csv"), "DLOCK-export-2026-11-30.csv");
        assert_eq!(dated_file_name("DLOCK-export", r"..\evil", "csv"), "DLOCK-export.csv");
        assert_eq!(dated_file_name("DLOCK-export", "2026/11/30", "csv"), "DLOCK-export.csv");
    }

    #[test]
    fn an_export_is_written_remembered_and_can_be_deleted() {
        let dir = test_dir("export");
        let mut db = dlock_core::vault::new_database(&dlock_core::vault::KdfParams {
            iterations: 1,
            memory_bytes: 1024 * 1024,
            parallelism: 1,
        });
        db.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected("Title", "Example");
            entry.set_protected("Password", "Test123!");
        });
        let path = dir.join("DLOCK-export.csv");
        let reminder = dir.join("reminder.txt");
        remember_csv(&reminder, &path).unwrap();

        assert_eq!(write_export(&db, &path), Ok(1));
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("Title,URL,Username,Password,Notes,OTPAuth"));
        assert!(text.contains("Example,,,Test123!,,"));
        assert_eq!(leftover_csv(&reminder).unwrap(), Some(path.clone()));

        delete_leftover_csv(&reminder).unwrap();
        assert!(!path.exists() && !reminder.exists());
    }

    #[test]
    fn a_failed_export_leaves_no_file() {
        let dir = test_dir("export_failed");
        let db = dlock_core::vault::new_database(&dlock_core::vault::KdfParams {
            iterations: 1,
            memory_bytes: 1024 * 1024,
            parallelism: 1,
        });
        let path = dir.join("missing folder").join("export.csv");
        assert!(write_export(&db, &path).is_err());
        assert!(!path.exists());
        assert!(is_csv(&path) && is_csv(Path::new("A.CSV")) && !is_csv(Path::new("vault.kdbx")));
    }
}
