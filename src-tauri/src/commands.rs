//! Commands the UI can call. All are `async` so they never run on the main (UI) thread, and the
//! slow ones (Argon2 key derivation) run on a blocking-task thread.

use std::sync::MutexGuard;

use dlock_core::audit::{self, AuditRow};
use dlock_core::entries::{self, DeletedRow, EntryDetails, EntryInput, EntrySummary, OtpCodeRow};
use dlock_core::generator::{self, GeneratorOptions};
use dlock_core::qr;
use dlock_core::session::Session;
use dlock_core::settings::Settings;
use dlock_core::totp::{self, OtpCode};
use dlock_core::vault::{KdfParams, VaultError};
use dlock_core::SecretString;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::clipboard;
use crate::shared::SharedSession;

/// The process's vault session ([`shared::SESSION`]), as seen by the commands.
pub struct VaultState(pub &'static SharedSession);

impl VaultState {
    /// The session, locked first if its auto-lock time is up.
    pub(crate) fn session(&self) -> Result<MutexGuard<'_, Session>, String> {
        self.0.session()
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

/// Unlocks the vault, then deletes for good what Recently Deleted kept long enough.
#[tauri::command]
pub async fn unlock_vault(app: AppHandle, password: String) -> Result<(), String> {
    let shared = app.state::<VaultState>().0;
    run_blocking(app, move |session| {
        session.unlock(SecretString::from(password))?;
        shared.purge_after_unlock(session);
        Ok(())
    })
    .await
}

/// Locks the vault; the lock hook set up in `lib.rs` then forgets a CSV chosen for import and
/// clears the clipboard if it still holds something DLOCK copied.
#[tauri::command]
pub async fn lock_vault(state: State<'_, VaultState>) -> Result<(), String> {
    state.0.lock()
}

/// The user touched or typed in DLOCK; restarts the inactivity time.
#[tauri::command]
pub async fn note_activity(state: State<'_, VaultState>) -> Result<(), String> {
    state.0.note_activity()
}

#[tauri::command]
pub async fn get_settings(state: State<'_, VaultState>) -> Result<Settings, String> {
    state.0.settings()
}

#[tauri::command]
pub async fn save_settings(state: State<'_, VaultState>, settings: Settings) -> Result<(), String> {
    state.0.save_settings(settings)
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

/// The entry's current 2FA code (never its secret).
#[tauri::command]
pub async fn get_otp_code(state: State<'_, VaultState>, id: String) -> Result<OtpCode, String> {
    let now = totp::unix_now().map_err(|err| err.to_string())?;
    let session = state.session()?;
    let vault = session.vault().map_err(|err| err.to_string())?;
    entries::otp_code(vault, &id, now).map_err(|err| err.to_string())
}

/// The current codes of all entries with 2FA, for the Codes view.
#[tauri::command]
pub async fn list_otp_codes(state: State<'_, VaultState>) -> Result<Vec<OtpCodeRow>, String> {
    let now = totp::unix_now().map_err(|err| err.to_string())?;
    let session = state.session()?;
    Ok(entries::list_otp_codes(session.vault().map_err(|err| err.to_string())?, now))
}

/// Adds an entry (with `wifi`, a Wi-Fi network in the Wi-Fi group) and saves the vault; returns the
/// new entry's id.
#[tauri::command]
pub async fn create_entry(app: AppHandle, entry: EntryInput, wifi: bool) -> Result<String, String> {
    run_blocking(app, move |session| {
        session.edit(|db| if wifi { entries::create_wifi_entry(db, &entry) } else { entries::create_entry(db, &entry) })
    })
    .await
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

/// The entries in Recently Deleted (the Recycle Bin).
#[tauri::command]
pub async fn list_deleted(state: State<'_, VaultState>) -> Result<Vec<DeletedRow>, String> {
    let session = state.session()?;
    Ok(entries::list_deleted(session.vault().map_err(|err| err.to_string())?))
}

/// Moves an entry out of Recently Deleted and saves the vault.
#[tauri::command]
pub async fn restore_entry(app: AppHandle, id: String) -> Result<(), String> {
    run_blocking(app, move |session| session.edit(|db| entries::restore_entry(db, &id))).await
}

/// Deletes an entry in Recently Deleted for good (also on the other devices at the next sync) and
/// saves the vault.
#[tauri::command]
pub async fn purge_entry(app: AppHandle, id: String) -> Result<(), String> {
    run_blocking(app, move |session| session.edit(|db| entries::purge_entry(db, &id))).await
}

/// Deletes everything in Recently Deleted for good and saves the vault; returns how many entries.
#[tauri::command]
pub async fn empty_recently_deleted(app: AppHandle) -> Result<usize, String> {
    run_blocking(app, move |session| session.edit(|db| Ok(entries::empty_recently_deleted(db)))).await
}

/// The Security section's findings (weak, reused, no 2FA) by entry id; never a password. Runs on a
/// background thread: password-strength estimates take a moment on a large vault.
#[tauri::command]
pub async fn security_audit(app: AppHandle) -> Result<Vec<AuditRow>, String> {
    run_blocking(app, |session| Ok(audit::audit(session.vault()?))).await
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
    Otp,
}

/// Copies an entry's username, password or current 2FA code to the clipboard (the password never
/// passes through the UI) and returns after how many seconds DLOCK clears it.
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
            CopyField::Otp => totp::unix_now()
                .map_err(Into::into)
                .and_then(|now| entries::otp_code(vault, &id, now))
                .map(|otp| otp.code),
        }
        .map_err(|err| err.to_string())?
    };
    clipboard::copy_secret(&app, text)?;
    Ok(clipboard::CLEAR_AFTER.as_secs())
}

/// Which QR code the picture should hold.
#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum QrKind {
    /// A 2FA setup code (`otpauth://`).
    #[default]
    Otp,
    /// The laptop's pairing code.
    Pairing,
    /// Another DLOCK's sharing code.
    Share,
}

/// Reads the QR code of `kind` from a QR-code picture or camera frame (PNG or JPEG) sent as base64
/// text; `None` when it shows no QR code (the live scanner then tries the next frame). Doesn't
/// touch the vault.
#[tauri::command]
pub async fn decode_qr_image(picture: String, kind: Option<QrKind>) -> Result<Option<String>, String> {
    let kind = kind.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || read_qr(&picture, kind))
        .await
        .map_err(|_| "internal error: the task stopped unexpectedly".to_string())?
}

fn read_qr(base64_text: &str, kind: QrKind) -> Result<Option<String>, String> {
    let bytes = picture_bytes(base64_text)?;
    let found = match kind {
        QrKind::Otp => qr::decode_qr(&bytes),
        QrKind::Pairing => qr::decode_pairing_qr(&bytes),
        QrKind::Share => qr::decode_share_qr(&bytes),
    };
    match found {
        Ok(link) => Ok(Some(link)),
        Err(qr::QrError::NoQrFound) => Ok(None),
        Err(err) => Err(err.to_string()),
    }
}

/// The picture's bytes from its base64 text. A text too long for an allowed picture is refused
/// before decoding, so it isn't copied again.
fn picture_bytes(base64_text: &str) -> Result<Vec<u8>, String> {
    if base64_text.len() > qr::MAX_IMAGE_BYTES.div_ceil(3) * 4 {
        return Err(qr::QrError::TooLarge.to_string());
    }
    BASE64
        .decode(base64_text)
        .map_err(|_| "internal error: the picture wasn't sent correctly".to_string())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picture_bytes_decodes_base64() {
        assert_eq!(picture_bytes("iVBORw0KGgo=").unwrap(), b"\x89PNG\r\n\x1a\n");
    }

    #[test]
    fn picture_bytes_refuses_bad_text() {
        assert!(picture_bytes("not base64!").is_err());
    }

    #[test]
    fn read_qr_reports_a_picture_without_qr_code_as_none() {
        // An 8×8 white PNG.
        let blank = "iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAAAAADhZOFXAAAADklEQVR4nGP4DwUMlDEA98A/wbI0QbsAAAAASUVORK5CYII=";
        assert_eq!(read_qr(blank, QrKind::Otp), Ok(None));
    }

    #[test]
    fn read_qr_reports_other_problems_as_errors() {
        assert_eq!(read_qr("bm90IGEgcGljdHVyZQ==", QrKind::Pairing), Err(qr::QrError::UnsupportedImage.to_string()));
        assert!(read_qr("not base64!", QrKind::Share).is_err());
    }

    #[test]
    fn picture_bytes_refuses_oversized_text_before_decoding() {
        let largest = BASE64.encode(vec![0u8; qr::MAX_IMAGE_BYTES]);
        assert_eq!(picture_bytes(&largest).unwrap().len(), qr::MAX_IMAGE_BYTES);
        let too_long = "A".repeat(largest.len() + 4);
        assert_eq!(picture_bytes(&too_long), Err(qr::QrError::TooLarge.to_string()));
    }
}
