//! Commands the UI can call. All are `async` so they never run on the main (UI) thread, and the
//! slow ones (Argon2 key derivation) run on a blocking-task thread.

use std::sync::{Mutex, MutexGuard};

use dlock_core::entries::{self, EntryDetails, EntryInput, EntrySummary};
use dlock_core::generator::{self, GeneratorOptions};
use dlock_core::session::Session;
use dlock_core::vault::{KdfParams, VaultError};
use dlock_core::SecretString;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::clipboard;

/// The app's single vault session, shared by all commands.
pub struct VaultState(pub Mutex<Session>);

impl VaultState {
    fn session(&self) -> Result<MutexGuard<'_, Session>, String> {
        self.0.lock().map_err(|_| "internal error: vault state is unavailable".to_string())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultStatus {
    exists: bool,
    unlocked: bool,
    path: String,
}

#[tauri::command]
pub async fn vault_status(state: State<'_, VaultState>) -> Result<VaultStatus, String> {
    let session = state.session()?;
    Ok(VaultStatus {
        exists: session.path().try_exists().map_err(|err| err.to_string())?,
        unlocked: session.is_unlocked(),
        path: session.path().display().to_string(),
    })
}

#[tauri::command]
pub async fn create_vault(app: AppHandle, password: String) -> Result<(), String> {
    run_blocking(app, move |session| {
        *session = Session::create(session.path(), SecretString::from(password), &KdfParams::default())?;
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn unlock_vault(app: AppHandle, password: String) -> Result<(), String> {
    run_blocking(app, move |session| session.unlock(SecretString::from(password))).await
}

/// Locks the vault and clears the clipboard if it still holds something DLOCK copied.
#[tauri::command]
pub async fn lock_vault(app: AppHandle, state: State<'_, VaultState>) -> Result<(), String> {
    state.session()?.lock();
    clipboard::clear_copy(&app, None);
    Ok(())
}

#[tauri::command]
pub async fn list_entries(state: State<'_, VaultState>) -> Result<Vec<EntrySummary>, String> {
    let session = state.session()?;
    Ok(entries::list_entries(session.vault().map_err(|err| err.to_string())?))
}

#[tauri::command]
pub async fn get_entry(state: State<'_, VaultState>, id: String) -> Result<EntryDetails, String> {
    let session = state.session()?;
    let vault = session.vault().map_err(|err| err.to_string())?;
    entries::entry_details(vault, &id).map_err(|err| err.to_string())
}

/// The only command that sends a stored password to the UI, called when the user chooses to
/// reveal it.
#[tauri::command]
pub async fn reveal_password(state: State<'_, VaultState>, id: String) -> Result<String, String> {
    let session = state.session()?;
    let vault = session.vault().map_err(|err| err.to_string())?;
    entries::entry_password(vault, &id).map_err(|err| err.to_string())
}

/// Adds an entry and saves the vault; returns the new entry's id.
#[tauri::command]
pub async fn create_entry(app: AppHandle, entry: EntryInput) -> Result<String, String> {
    run_blocking(app, move |session| session.edit(|db| Ok(entries::create_entry(db, &entry)))).await
}

#[tauri::command]
pub async fn update_entry(app: AppHandle, id: String, entry: EntryInput) -> Result<(), String> {
    run_blocking(app, move |session| session.edit(|db| entries::update_entry(db, &id, &entry))).await
}

/// Moves an entry to the Recycle Bin and saves the vault.
#[tauri::command]
pub async fn delete_entry(app: AppHandle, id: String) -> Result<(), String> {
    run_blocking(app, move |session| session.edit(|db| entries::delete_entry(db, &id))).await
}

/// A new random password or passphrase (OS random source) for the entry form.
#[tauri::command]
pub async fn generate_password(options: GeneratorOptions) -> Result<String, String> {
    generator::generate(&options).map_err(|err| err.to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CopyField {
    Username,
    Password,
}

/// Copies an entry's username or password to the clipboard (the password never passes through the
/// UI) and returns after how many seconds DLOCK clears it.
#[tauri::command]
pub async fn copy_field(
    app: AppHandle,
    state: State<'_, VaultState>,
    id: String,
    field: CopyField,
) -> Result<u64, String> {
    let text = {
        let session = state.session()?;
        let vault = session.vault().map_err(|err| err.to_string())?;
        match field {
            CopyField::Username => entries::entry_details(vault, &id).map(|details| details.username),
            CopyField::Password => entries::entry_password(vault, &id),
        }
        .map_err(|err| err.to_string())?
    };
    clipboard::copy_secret(&app, text)?;
    Ok(clipboard::CLEAR_AFTER.as_secs())
}

/// Runs `work` on the session on a thread meant for slow, blocking work (Argon2 when unlocking or
/// saving), and turns vault errors into their (secret-free) messages for the UI.
async fn run_blocking<T, F>(app: AppHandle, work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(&mut Session) -> Result<T, VaultError> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<VaultState>();
        let mut session = state.session()?;
        work(&mut session).map_err(|err| err.to_string())
    })
    .await
    .map_err(|_| "internal error: the task stopped unexpectedly".to_string())?
}
