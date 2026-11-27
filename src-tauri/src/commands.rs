//! Commands the UI can call. All are `async` so they never run on the main (UI) thread, and the
//! slow ones (Argon2 key derivation) run on a blocking-task thread.

use std::sync::{Mutex, MutexGuard};

use dlock_core::session::Session;
use dlock_core::vault::{KdfParams, VaultError};
use dlock_core::SecretString;
use serde::Serialize;
use tauri::{AppHandle, Manager, State};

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

#[tauri::command]
pub async fn lock_vault(state: State<'_, VaultState>) -> Result<(), String> {
    state.session()?.lock();
    Ok(())
}

/// Runs `work` on the session on a thread meant for slow, blocking work, and turns vault errors
/// into their (secret-free) messages for the UI.
async fn run_blocking<F>(app: AppHandle, work: F) -> Result<(), String>
where
    F: FnOnce(&mut Session) -> Result<(), VaultError> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<VaultState>();
        let mut session = state.session()?;
        work(&mut session).map_err(|err| err.to_string())
    })
    .await
    .map_err(|_| "internal error: the task stopped unexpectedly".to_string())?
}
