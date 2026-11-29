//! Windows only: unlock with Windows Hello (face, fingerprint or PIN), the Windows counterpart of
//! Android's fingerprint unlock. Same command names and answers as the Android plugin, so the UI
//! treats both alike.
//!
//! How the master password is protected: Windows Hello keeps a private key for DLOCK (in the
//! laptop's TPM chip when it has one) that only signs something after you pass Hello's check. DLOCK
//! has it sign a random "challenge"; a SHA-256 of that signature is the AES-256-GCM key that
//! encrypts the master password. Signing the same challenge again gives the same signature, so the
//! key can be made again only through Hello (KeePassXC does the same). Enabling checks that this
//! holds on this PC by signing twice.
//!
//! The encrypted copy lives in memory only: closing DLOCK or restarting Windows removes it, so the
//! master password is always needed after a restart. It also stops working after the "master
//! password every N days" setting, and while it can't be used DLOCK asks for the master password.

use std::sync::Mutex;
use std::thread;
use std::time::{Duration, SystemTime};

use aes_gcm::aead::{Aead, Generate, Key, KeyInit, Nonce};
use aes_gcm::Aes256Gcm;
use dlock_core::settings::Settings;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Manager, State};
use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize};
use windows::Win32::UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow};
use windows::core::{Array, HSTRING, w};

use crate::shared::{SESSION, UnlockError};

/// Name of DLOCK's key in Windows Hello.
const KEY_NAME: &str = "io.github.daebug.dlock";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// The encrypted master password, if Hello unlock is ready.
#[derive(Default)]
pub struct HelloState(Mutex<Option<Sealed>>);

#[derive(Clone)]
struct Sealed {
    /// What Hello signs (random, made when sealing).
    challenge: [u8; 32],
    nonce: Nonce<Aes256Gcm>,
    ciphertext: Vec<u8>,
    /// When the master password was last typed; the copy expires N days later.
    since: SystemTime,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
enum QuickUnlockState {
    Off,
    Unavailable,
    NeedsMasterPassword,
    Ready,
}

#[derive(Serialize)]
pub struct QuickUnlockStatus {
    state: QuickUnlockState,
    /// Windows Hello is set up on this PC (the Android name is kept for the shared UI).
    biometric: bool,
}

/// Whether you finished (`true`) or cancelled Hello's prompt (`false`).
#[derive(Serialize)]
pub struct Done {
    done: bool,
}

/// Encrypts `password` with the key made from Hello's `signature`.
fn seal(signature: &[u8], challenge: [u8; 32], password: &[u8], now: SystemTime) -> Result<Sealed, String> {
    let nonce = Nonce::<Aes256Gcm>::generate();
    let ciphertext = cipher(signature)
        .encrypt(&nonce, password)
        .map_err(|_| "internal error: the master password couldn't be encrypted".to_string())?;
    Ok(Sealed { challenge, nonce, ciphertext, since: now })
}

/// The master password, if `signature` is the one it was sealed with.
fn open(signature: &[u8], sealed: &Sealed) -> Option<Vec<u8>> {
    cipher(signature).decrypt(&sealed.nonce, sealed.ciphertext.as_slice()).ok()
}

fn cipher(signature: &[u8]) -> Aes256Gcm {
    Aes256Gcm::new(&Sha256::digest(signature))
}

/// Usable unless the N days are over; a time in the future (clock set back) counts as expired.
fn is_current(sealed: &Sealed, settings: &Settings, now: SystemTime) -> bool {
    now.duration_since(sealed.since)
        .is_ok_and(|age| age < DAY * settings.master_password_days)
}

fn state_for(settings: &Settings, supported: bool, sealed: Option<&Sealed>, now: SystemTime) -> QuickUnlockState {
    if !settings.quick_unlock {
        QuickUnlockState::Off
    } else if !supported {
        QuickUnlockState::Unavailable
    } else if sealed.is_some_and(|sealed| is_current(sealed, settings, now)) {
        QuickUnlockState::Ready
    } else {
        QuickUnlockState::NeedsMasterPassword
    }
}

impl HelloState {
    fn get(&self) -> Result<Option<Sealed>, String> {
        Ok(self.lock()?.clone())
    }

    fn set(&self, sealed: Option<Sealed>) -> Result<(), String> {
        *self.lock()? = sealed;
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Option<Sealed>>, String> {
        self.0.lock().map_err(|_| "internal error: Windows Hello state is unavailable".to_string())
    }
}

/// Lets Windows' calls work on this (thread-pool) thread; repeating it is harmless.
fn init_thread() {
    // SAFETY: plain COM/WinRT initialisation of the current thread; "already initialised" is fine.
    let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
}

fn hello_supported() -> Result<bool, String> {
    init_thread();
    KeyCredentialManager::IsSupportedAsync()
        .and_then(|operation| operation.join())
        .map_err(|err| format!("Windows Hello isn't available: {}", err.message()))
}

/// DLOCK's Hello key, created on first use. `None` if you cancelled.
fn credential() -> Result<Option<KeyCredential>, String> {
    let name = HSTRING::from(KEY_NAME);
    let opened = KeyCredentialManager::OpenAsync(&name).and_then(|operation| operation.join()).map_err(hello_error)?;
    let result = match opened.Status().map_err(hello_error)? {
        KeyCredentialStatus::NotFound => KeyCredentialManager::RequestCreateAsync(&name, KeyCredentialCreationOption::FailIfExists)
            .and_then(|operation| operation.join())
            .map_err(hello_error)?,
        _ => opened,
    };
    match result.Status().map_err(hello_error)? {
        KeyCredentialStatus::Success => result.Credential().map(Some).map_err(hello_error),
        status => status_result(status).map(|()| None),
    }
}

/// Hello's signature over `challenge`, after its prompt. `None` if you cancelled.
fn sign(challenge: &[u8]) -> Result<Option<Vec<u8>>, String> {
    init_thread();
    let Some(credential) = credential()? else {
        return Ok(None);
    };
    bring_prompt_forward();
    let data = CryptographicBuffer::CreateFromByteArray(challenge).map_err(hello_error)?;
    let result = credential.RequestSignAsync(&data).and_then(|operation| operation.join()).map_err(hello_error)?;
    let status = result.Status().map_err(hello_error)?;
    if status != KeyCredentialStatus::Success {
        return status_result(status).map(|()| None);
    }
    let mut signature = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&result.Result().map_err(hello_error)?, &mut signature).map_err(hello_error)?;
    Ok(Some(signature.to_vec()))
}

/// Cancelling (or choosing the password) is `Ok`; other statuses are errors.
fn status_result(status: KeyCredentialStatus) -> Result<(), String> {
    match status {
        KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => Ok(()),
        KeyCredentialStatus::SecurityDeviceLocked => {
            Err("Windows Hello is locked after too many tries; use the master password.".into())
        }
        _ => Err("Windows Hello couldn't check it's you; use the master password.".into()),
    }
}

fn hello_error(err: windows::core::Error) -> String {
    format!("Windows Hello failed: {}", err.message())
}

/// Hello's prompt for a desktop app can open behind DLOCK's window. Like KeePassXC and Chromium,
/// DLOCK looks for it a few times and brings it to the front.
fn bring_prompt_forward() {
    thread::spawn(|| {
        for _ in 0..3 {
            thread::sleep(Duration::from_millis(500));
            // SAFETY: looks up a top-level window by its class name; the handle is used at once.
            if let Ok(window) = unsafe { FindWindowW(w!("Credential Dialog Xaml Host"), None) } {
                // SAFETY: `window` was just found; if it closed meanwhile the call just fails.
                let _ = unsafe { SetForegroundWindow(window) };
                return;
            }
        }
    });
}

/// Runs Hello work off the async threads: its calls wait for your answer.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work).await.map_err(|err| err.to_string())?
}

/// Signs a new challenge and seals the master password with it (one Hello prompt).
fn arm(state: &HelloState) -> Result<bool, String> {
    let challenge: [u8; 32] = Key::<Aes256Gcm>::generate().into();
    let Some(signature) = sign(&challenge)? else {
        return Ok(false);
    };
    let password = SESSION.password_for_wrap()?;
    state.set(Some(seal(&signature, challenge, &password, SystemTime::now())?))?;
    Ok(true)
}

#[tauri::command]
pub async fn quick_unlock_status(hello: State<'_, HelloState>) -> Result<QuickUnlockStatus, String> {
    let settings = SESSION.settings()?;
    let sealed = hello.get()?;
    let supported = blocking(hello_supported).await?;
    let state = state_for(&settings, supported, sealed.as_ref(), SystemTime::now());
    Ok(QuickUnlockStatus { state, biometric: supported })
}

/// Unlocks with Windows Hello. A copy that is expired or no longer opens the vault is dropped.
#[tauri::command]
pub async fn quick_unlock(hello: State<'_, HelloState>) -> Result<Done, String> {
    let settings = SESSION.settings()?;
    let now = SystemTime::now();
    let Some(sealed) = hello.get()?.filter(|sealed| settings.quick_unlock && is_current(sealed, &settings, now)) else {
        hello.set(None)?;
        return Err("Windows Hello unlock has expired; use the master password.".into());
    };
    let challenge = sealed.challenge;
    let Some(signature) = blocking(move || sign(&challenge)).await? else {
        return Ok(Done { done: false });
    };
    let Some(password) = open(&signature, &sealed) else {
        hello.set(None)?;
        return Err("Windows Hello gave a different answer than before; use the master password.".into());
    };
    match blocking(move || Ok(SESSION.unlock(password))).await? {
        Ok(()) => Ok(Done { done: true }),
        Err(UnlockError::WrongPassword) => {
            // The master password was changed (e.g. in KeePassXC).
            hello.set(None)?;
            Err("The master password has changed; unlock with it once to use Windows Hello again.".into())
        }
        Err(UnlockError::Other(message)) => Err(message),
    }
}

/// Turns Hello unlock on: checks that Hello signs the same way twice, then seals the master
/// password. Only while unlocked (the master password comes from Rust, never from the UI).
#[tauri::command]
pub async fn enable_quick_unlock(hello: State<'_, HelloState>) -> Result<Done, String> {
    if !SESSION.is_unlocked()? {
        return Err(dlock_core::vault::VaultError::Locked.to_string());
    }
    let challenge: [u8; 32] = Key::<Aes256Gcm>::generate().into();
    let signatures = blocking(move || {
        let Some(first) = sign(&challenge)? else { return Ok(None) };
        let Some(second) = sign(&challenge)? else { return Ok(None) };
        Ok(Some((first, second)))
    })
    .await?;
    let Some((first, second)) = signatures else {
        return Ok(Done { done: false });
    };
    if first != second {
        return Err("Windows Hello on this PC signs differently each time, so DLOCK can't use it to unlock.".into());
    }
    let password = SESSION.password_for_wrap()?;
    hello.set(Some(seal(&first, challenge, &password, SystemTime::now())?))?;
    Ok(Done { done: true })
}

/// Turns Hello unlock off: forgets the encrypted copy and deletes DLOCK's Hello key.
#[tauri::command]
pub async fn disable_quick_unlock(hello: State<'_, HelloState>) -> Result<(), String> {
    hello.set(None)?;
    blocking(|| {
        init_thread();
        // A key that is already gone is fine.
        let _ = KeyCredentialManager::DeleteAsync(&HSTRING::from(KEY_NAME)).and_then(|operation| operation.join());
        Ok(())
    })
    .await
}

/// After a master-password unlock: restarts the N days, or (after DLOCK started, or once the copy
/// expired) asks Hello once to seal the master password again.
#[tauri::command]
pub async fn after_master_unlock(app: AppHandle, hello: State<'_, HelloState>) -> Result<(), String> {
    if !SESSION.settings()?.quick_unlock {
        return Ok(());
    }
    if let Some(mut sealed) = hello.get()? {
        sealed.since = SystemTime::now();
        return hello.set(Some(sealed));
    }
    blocking(move || arm(&app.state::<HelloState>()).map(drop)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &[u8] = b"Test123!";
    const SIGNATURE: &[u8] = b"a fake Hello signature";

    fn settings(quick_unlock: bool, days: u32) -> Settings {
        Settings { quick_unlock, master_password_days: days, ..Settings::default() }
    }

    fn sealed_at(now: SystemTime) -> Sealed {
        seal(SIGNATURE, [7; 32], PASSWORD, now).unwrap()
    }

    #[test]
    fn the_same_signature_opens_the_password() {
        let sealed = sealed_at(SystemTime::now());
        assert_ne!(sealed.ciphertext, PASSWORD);
        assert_eq!(open(SIGNATURE, &sealed).unwrap(), PASSWORD);
    }

    #[test]
    fn another_signature_or_changed_data_opens_nothing() {
        let sealed = sealed_at(SystemTime::now());
        assert!(open(b"another signature", &sealed).is_none());
        let mut tampered = sealed.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(open(SIGNATURE, &tampered).is_none());
    }

    #[test]
    fn every_seal_uses_a_new_nonce() {
        let now = SystemTime::now();
        assert_ne!(sealed_at(now).nonce, sealed_at(now).nonce);
    }

    #[test]
    fn the_copy_expires_after_n_days_and_when_the_clock_goes_back() {
        let now = SystemTime::now();
        let sealed = sealed_at(now);
        assert!(is_current(&sealed, &settings(true, 7), now + DAY * 6));
        assert!(!is_current(&sealed, &settings(true, 7), now + DAY * 7));
        assert!(!is_current(&sealed, &settings(true, 7), now - Duration::from_secs(1)));
    }

    #[test]
    fn states_follow_the_setting_hello_and_the_copy() {
        let now = SystemTime::now();
        let sealed = sealed_at(now);
        assert_eq!(state_for(&settings(false, 7), true, Some(&sealed), now), QuickUnlockState::Off);
        assert_eq!(state_for(&settings(true, 7), false, Some(&sealed), now), QuickUnlockState::Unavailable);
        assert_eq!(state_for(&settings(true, 7), true, None, now), QuickUnlockState::NeedsMasterPassword);
        assert_eq!(state_for(&settings(true, 7), true, Some(&sealed), now), QuickUnlockState::Ready);
        assert_eq!(
            state_for(&settings(true, 1), true, Some(&sealed), now + DAY),
            QuickUnlockState::NeedsMasterPassword
        );
    }
}
