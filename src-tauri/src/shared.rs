//! The one vault session of DLOCK's process, shared by the Tauri UI commands and, on Android, by
//! the Kotlin parts (autofill, quick unlock) through `android_bridge`, together with the device
//! settings and the auto-lock timer. Whichever side starts first creates it; both must name the
//! same folder, so there is never a second vault.
//!
//! Every use of the session first checks the auto-lock times, so a vault that should have locked
//! (e.g. while Android had DLOCK frozen in the background) is locked before anything reads it.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, Once, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime};

use dlock_core::{ExposeSecret, SecretString};
use dlock_core::autofill::{self, FieldInfo, MatchRequest};
use dlock_core::autolock::AutoLock;
use dlock_core::totp;
use dlock_core::session::Session;
use dlock_core::settings::{self, Settings};
use dlock_core::vault::VaultError;

/// File name of the vault inside the app's private data folder.
pub const VAULT_FILE_NAME: &str = "vault.kdbx";
/// File name of the device settings, next to the vault.
pub const SETTINGS_FILE_NAME: &str = "settings.json";
/// How often the background thread checks whether the vault should lock.
const CHECK_EVERY: Duration = Duration::from_secs(5);

/// Why an unlock from Kotlin failed. A wrong password is told apart, so a fingerprint-unlock copy
/// of an old master password can be deleted.
#[derive(Debug, PartialEq)]
pub enum UnlockError {
    WrongPassword,
    Other(String),
}

impl std::fmt::Display for UnlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongPassword => VaultError::WrongPassword.fmt(f),
            Self::Other(message) => f.write_str(message),
        }
    }
}

/// Runs after an unlocked vault was locked (clears the clipboard, tells the UI).
type LockHook = Box<dyn Fn() + Send + Sync>;

/// The process's session: [`SESSION`] in the app, separate instances in tests.
pub struct SharedSession {
    state: OnceLock<State>,
    on_lock: OnceLock<LockHook>,
    checker: Once,
}

struct State {
    session: Mutex<Session>,
    settings_path: PathBuf,
    settings: Mutex<Settings>,
    auto_lock: Mutex<AutoLock>,
}

/// The vault session of this process.
pub static SESSION: SharedSession = SharedSession::new();

// Only `android_bridge` calls some of these, but they are built and tested on every platform.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
impl SharedSession {
    pub const fn new() -> Self {
        Self {
            state: OnceLock::new(),
            on_lock: OnceLock::new(),
            checker: Once::new(),
        }
    }

    /// Sets up the session (locked) for `vault.kdbx` in `data_dir` and loads the settings, on
    /// first use. Fails if it was already set up for a different folder.
    pub fn init(&self, data_dir: &Path) -> Result<(), String> {
        let path = data_dir.join(VAULT_FILE_NAME);
        let state = self.state.get_or_init(|| {
            let settings_path = data_dir.join(SETTINGS_FILE_NAME);
            State {
                session: Mutex::new(Session::locked(path.clone())),
                settings: Mutex::new(settings::load(&settings_path)),
                settings_path,
                auto_lock: Mutex::new(AutoLock::new(SystemTime::now())),
            }
        });
        if lock(&state.session)?.path() != path {
            return Err("internal error: DLOCK was started with two different data folders".into());
        }
        Ok(())
    }

    /// Sets what happens after an unlocked vault is locked (only the first call counts).
    pub fn set_on_lock(&self, hook: impl Fn() + Send + Sync + 'static) {
        let _ = self.on_lock.set(Box::new(hook));
    }

    /// Starts the thread that locks the vault when its time is up (once per process).
    pub fn start_checker(&'static self) {
        self.checker.call_once(|| {
            // If the thread can't start, the vault still locks on its next use (see `session`).
            let _ = thread::Builder::new().name("dlock-auto-lock".into()).spawn(move || {
                loop {
                    thread::sleep(CHECK_EVERY);
                    // Errors mean the state is unusable; the next use of the session reports them.
                    let _ = self.check_auto_lock(SystemTime::now());
                }
            });
        });
    }

    /// The session, after locking it if its auto-lock time is up.
    pub fn session(&self) -> Result<MutexGuard<'_, Session>, String> {
        self.check_auto_lock(SystemTime::now())?;
        lock(&self.state()?.session)
    }

    pub fn is_unlocked(&self) -> Result<bool, String> {
        Ok(self.session()?.is_unlocked())
    }

    /// Unlocks the vault with the master password given as UTF-8 bytes (the bytes are moved into a
    /// `SecretString`, which wipes them on lock). Never creates a vault. Slow (Argon2).
    pub fn unlock(&self, password: Vec<u8>) -> Result<(), UnlockError> {
        let password = String::from_utf8(password)
            .map_err(|_| UnlockError::Other("internal error: the password wasn't sent correctly".into()))?;
        let mut session = self.session().map_err(UnlockError::Other)?;
        if !session.path().try_exists().map_err(|err| UnlockError::Other(err.to_string()))? {
            return Err(UnlockError::Other("There is no vault yet: open DLOCK to create one.".into()));
        }
        session.unlock(SecretString::from(password)).map_err(|err| match err {
            VaultError::WrongPassword | VaultError::EmptyPassword => UnlockError::WrongPassword,
            other => UnlockError::Other(other.to_string()),
        })
    }

    /// A copy of the master password as UTF-8 bytes, for encrypting it with the Android Keystore
    /// (fingerprint unlock). Only while unlocked.
    pub fn password_for_wrap(&self) -> Result<Vec<u8>, String> {
        let session = self.session()?;
        let password = session.master_password().map_err(|err| err.to_string())?;
        Ok(password.expose_secret().as_bytes().to_vec())
    }

    /// Autofill: the entries for the app/website in `request_json` (a `MatchRequest`), as JSON.
    pub fn autofill_matches(&self, request_json: &str) -> Result<String, String> {
        let request: MatchRequest = from_json(request_json)?;
        let session = self.session()?;
        to_json(&autofill::find_matches(session.vault().map_err(|err| err.to_string())?, &request))
    }

    /// Autofill "Choose from DLOCK…": every entry (no passwords), as JSON.
    pub fn autofill_chooser(&self) -> Result<String, String> {
        let session = self.session()?;
        to_json(&autofill::chooser_list(session.vault().map_err(|err| err.to_string())?))
    }

    /// Autofill: the values to fill for the picked entry, as JSON. Counts as activity.
    pub fn autofill_values(&self, id: &str) -> Result<String, String> {
        let now = totp::unix_now().map_err(|err| err.to_string())?;
        let json = {
            let session = self.session()?;
            let values = autofill::fill_values(session.vault().map_err(|err| err.to_string())?, id, now)
                .map_err(|err| err.to_string())?;
            to_json(&values)?
        };
        self.note_activity()?;
        Ok(json)
    }

    /// "Remember for this app": saves `package` on the entry (see `autofill::remember_app`).
    pub fn remember_app(&self, id: &str, package: &str) -> Result<(), String> {
        self.session()?
            .edit(|db| autofill::remember_app(db, id, package))
            .map(drop)
            .map_err(|err| err.to_string())
    }

    /// Locks the vault; if it was unlocked, runs the lock hook.
    pub fn lock(&self) -> Result<(), String> {
        let was_unlocked = {
            let mut session = lock(&self.state()?.session)?;
            let was_unlocked = session.is_unlocked();
            session.lock();
            was_unlocked
        };
        if was_unlocked && let Some(hook) = self.on_lock.get() {
            hook();
        }
        Ok(())
    }

    /// The user did something in DLOCK or used autofill. A vault whose time was already up is
    /// locked rather than kept open.
    pub fn note_activity(&self) -> Result<(), String> {
        self.update_auto_lock(|auto_lock, now| auto_lock.note_activity(now))
    }

    pub fn went_to_background(&self) -> Result<(), String> {
        self.update_auto_lock(|auto_lock, now| auto_lock.went_to_background(now))
    }

    /// DLOCK is visible again (Android) or restored (Windows). If its background time ran out while
    /// Android kept it frozen, it locks now.
    pub fn came_to_foreground(&self) -> Result<(), String> {
        self.update_auto_lock(|auto_lock, _| auto_lock.came_to_foreground())
    }

    /// The phone's screen turned off, or Windows locked or is going to sleep: locks if the setting
    /// says so.
    pub fn screen_turned_off(&self) -> Result<(), String> {
        if self.settings()?.lock_on_screen_off {
            self.lock()?;
        }
        Ok(())
    }

    pub fn settings(&self) -> Result<Settings, String> {
        Ok(lock(&self.state()?.settings)?.clone())
    }

    /// Checks and saves new settings; they apply from the next auto-lock check. Only while
    /// unlocked, so nobody can loosen the auto-lock without the master password.
    pub fn save_settings(&self, new: Settings) -> Result<(), String> {
        if !self.is_unlocked()? {
            return Err(VaultError::Locked.to_string());
        }
        let state = self.state()?;
        let mut current = lock(&state.settings)?;
        settings::save(&state.settings_path, &new).map_err(|err| err.to_string())?;
        *current = new;
        Ok(())
    }

    /// Checks the auto-lock first (with the old times), then applies `change` at `now`.
    fn update_auto_lock(&self, change: impl FnOnce(&mut AutoLock, SystemTime)) -> Result<(), String> {
        let now = SystemTime::now();
        self.check_auto_lock(now)?;
        change(&mut *lock(&self.state()?.auto_lock)?, now);
        Ok(())
    }

    /// Locks the vault if its time is up at `now`. While it is locked, the inactivity time keeps
    /// restarting, so it counts from the unlock.
    fn check_auto_lock(&self, now: SystemTime) -> Result<(), String> {
        let state = self.state()?;
        let settings = self.settings()?;
        let unlocked = lock(&state.session)?.is_unlocked();
        let due = {
            let mut auto_lock = lock(&state.auto_lock)?;
            if unlocked {
                auto_lock.is_due(now, &settings)
            } else {
                auto_lock.note_activity(now);
                false
            }
        };
        if due {
            self.lock()?;
        }
        Ok(())
    }

    fn state(&self) -> Result<&State, String> {
        self.state.get().ok_or_else(|| "internal error: the vault isn't set up yet".to_string())
    }
}

/// Autofill: the username/password/2FA fields among the form fields in `fields_json` (a list of
/// `FieldInfo`), as JSON. Doesn't need the vault.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn classify_form(fields_json: &str) -> Result<String, String> {
    let fields: Vec<FieldInfo> = from_json(fields_json)?;
    to_json(&autofill::classify(&fields))
}

fn from_json<T: serde::de::DeserializeOwned>(json: &str) -> Result<T, String> {
    serde_json::from_str(json).map_err(|_| "internal error: the form description couldn't be read".to_string())
}

fn to_json(value: &impl serde::Serialize) -> Result<String, String> {
    serde_json::to_string(value).map_err(|_| "internal error: the answer couldn't be written".to_string())
}

/// Locks a mutex, turning a poisoned lock into a (secret-free) error message.
fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, String> {
    mutex.lock().map_err(|_| "internal error: vault state is unavailable".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use dlock_core::entries::{EntryInput, OtpChange, create_entry};
    use dlock_core::vault::KdfParams;

    const PASSWORD: &str = "Test123!";

    /// Cheap KDF settings so tests run fast.
    fn fast_kdf() -> KdfParams {
        KdfParams { iterations: 1, memory_bytes: 1024 * 1024, parallelism: 1 }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join("dlock-app-tests").join(format!("shared-{name}"));
        if dir.exists() {
            std::fs::remove_dir_all(&dir).expect("clear test folder");
        }
        std::fs::create_dir_all(&dir).expect("create test folder");
        dir
    }

    fn create_vault(dir: &Path) {
        Session::create(dir.join(VAULT_FILE_NAME), SecretString::from(PASSWORD), &fast_kdf())
            .expect("create test vault");
    }

    /// A session with a vault in a fresh folder, already unlocked.
    fn unlocked(name: &str) -> SharedSession {
        let shared = SharedSession::new();
        let dir = temp_dir(name);
        create_vault(&dir);
        shared.init(&dir).expect("init");
        shared.unlock(PASSWORD.into()).expect("unlock");
        shared
    }

    /// Counts how often the lock hook runs.
    fn count_locks(shared: &SharedSession) -> Arc<AtomicUsize> {
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        shared.set_on_lock(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        count
    }

    fn later(minutes: u64) -> SystemTime {
        SystemTime::now() + Duration::from_secs(minutes * 60)
    }

    #[test]
    fn init_twice_with_the_same_folder_is_fine() {
        let shared = SharedSession::new();
        let dir = temp_dir("same");
        shared.init(&dir).unwrap();
        shared.init(&dir).unwrap();
        assert_eq!(shared.session().unwrap().path(), dir.join(VAULT_FILE_NAME));
    }

    #[test]
    fn init_with_another_folder_is_refused() {
        let shared = SharedSession::new();
        shared.init(&temp_dir("one")).unwrap();
        assert!(shared.init(&temp_dir("two")).is_err());
    }

    #[test]
    fn using_it_before_init_is_an_error() {
        let shared = SharedSession::new();
        assert!(shared.is_unlocked().is_err());
        assert!(shared.unlock(PASSWORD.into()).is_err());
        assert!(shared.lock().is_err());
    }

    #[test]
    fn unlock_opens_the_vault_for_every_user_of_the_session() {
        let shared = unlocked("unlock");
        assert!(shared.is_unlocked().unwrap());
        assert!(shared.session().unwrap().vault().is_ok());
    }

    #[test]
    fn wrong_password_leaves_it_locked() {
        let shared = SharedSession::new();
        let dir = temp_dir("wrong");
        create_vault(&dir);
        shared.init(&dir).unwrap();
        assert_eq!(shared.unlock(b"Wrong123!".to_vec()), Err(UnlockError::WrongPassword));
        assert_eq!(shared.unlock(Vec::new()), Err(UnlockError::WrongPassword));
        assert!(!shared.is_unlocked().unwrap());
    }

    #[test]
    fn unlock_never_creates_a_vault() {
        let shared = SharedSession::new();
        let dir = temp_dir("missing");
        shared.init(&dir).unwrap();
        assert!(shared.unlock(PASSWORD.into()).is_err());
        assert!(!dir.join(VAULT_FILE_NAME).exists());
    }

    #[test]
    fn password_bytes_that_are_not_utf8_are_refused() {
        let shared = SharedSession::new();
        let dir = temp_dir("utf8");
        create_vault(&dir);
        shared.init(&dir).unwrap();
        assert!(shared.unlock(vec![0xff, 0xfe]).is_err());
        assert!(!shared.is_unlocked().unwrap());
    }

    #[test]
    fn classify_form_reads_and_writes_json() {
        let json = r#"[{"hints":["username"],"isText":true},{"inputType":129,"isText":true}]"#;
        assert_eq!(classify_form(json).unwrap(), r#"{"username":0,"passwords":[1],"otp":null}"#);
        assert!(classify_form("not json").is_err());
    }

    #[test]
    fn autofill_needs_an_unlocked_vault() {
        let shared = unlocked("autofill_locked");
        shared.lock().unwrap();
        assert!(shared.autofill_matches(r#"{"package":"com.example.app"}"#).is_err());
        assert!(shared.autofill_chooser().is_err());
        assert!(shared.autofill_values("any").is_err());
    }

    #[test]
    fn remember_then_match_then_fill() {
        let shared = unlocked("autofill_flow");
        let input = EntryInput {
            title: "Login".into(),
            username: "test@example.com".into(),
            password: Some("Test123!".into()),
            url: String::new(),
            notes: String::new(),
            tags: Vec::new(),
            otp: OtpChange::Keep,
        };
        let id = shared.session().unwrap().edit(|db| create_entry(db, &input)).unwrap();
        assert_eq!(shared.autofill_matches(r#"{"package":"com.example.app"}"#).unwrap(), "[]");

        shared.remember_app(&id, "com.example.app").unwrap();
        let matches = shared.autofill_matches(r#"{"package":"com.example.app"}"#).unwrap();
        assert!(matches.contains("\"title\":\"Login\"") && !matches.contains("Test123!"));
        assert!(shared.autofill_values(&id).unwrap().contains("\"password\":\"Test123!\""));
        assert!(shared.autofill_chooser().unwrap().contains(&id));
    }

    #[test]
    fn password_for_wrap_works_only_while_unlocked() {
        let shared = unlocked("wrap");
        assert_eq!(shared.password_for_wrap().unwrap(), PASSWORD.as_bytes());
        shared.lock().unwrap();
        assert!(shared.password_for_wrap().is_err());
    }

    #[test]
    fn lock_runs_the_hook_only_when_the_vault_was_unlocked() {
        let shared = unlocked("hook");
        let locks = count_locks(&shared);
        shared.lock().unwrap();
        shared.lock().unwrap();
        assert!(!shared.is_unlocked().unwrap());
        assert_eq!(locks.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn locks_once_the_idle_time_is_up() {
        let shared = unlocked("idle");
        let locks = count_locks(&shared);
        shared.check_auto_lock(later(4)).unwrap();
        assert!(shared.is_unlocked().unwrap());
        shared.check_auto_lock(later(5)).unwrap();
        assert!(!shared.is_unlocked().unwrap());
        assert_eq!(locks.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn unlocking_again_after_an_idle_lock_gives_a_full_idle_time() {
        let shared = unlocked("again_idle");
        shared.check_auto_lock(later(5)).unwrap();
        assert!(!shared.is_unlocked().unwrap());
        shared.unlock(PASSWORD.into()).unwrap();
        assert!(shared.is_unlocked().unwrap());
        shared.check_auto_lock(later(4)).unwrap();
        assert!(shared.is_unlocked().unwrap());
    }

    #[test]
    fn background_time_locks_and_coming_back_allows_a_new_unlock() {
        let shared = unlocked("again_background");
        shared.went_to_background().unwrap();
        shared.check_auto_lock(later(1)).unwrap();
        assert!(!shared.is_unlocked().unwrap());
        shared.came_to_foreground().unwrap();
        shared.unlock(PASSWORD.into()).unwrap();
        shared.check_auto_lock(later(4)).unwrap();
        assert!(shared.is_unlocked().unwrap());
    }

    #[test]
    fn coming_back_before_the_background_time_keeps_it_unlocked() {
        let shared = unlocked("back_in_time");
        shared.went_to_background().unwrap();
        shared.came_to_foreground().unwrap();
        shared.check_auto_lock(later(2)).unwrap();
        assert!(shared.is_unlocked().unwrap());
    }

    #[test]
    fn screen_off_locks_only_when_the_setting_is_on() {
        let shared = unlocked("screen_off");
        shared.save_settings(Settings { lock_on_screen_off: false, ..Settings::default() }).unwrap();
        shared.screen_turned_off().unwrap();
        assert!(shared.is_unlocked().unwrap());
        shared.save_settings(Settings::default()).unwrap();
        shared.screen_turned_off().unwrap();
        assert!(!shared.is_unlocked().unwrap());
    }

    #[test]
    fn saved_settings_apply_and_are_written_to_the_file() {
        let shared = unlocked("settings");
        let changed = Settings { idle_lock_minutes: 1, ..Settings::default() };
        shared.save_settings(changed.clone()).unwrap();
        assert_eq!(shared.settings().unwrap(), changed);
        let path = shared.state().unwrap().settings_path.clone();
        assert_eq!(settings::load(&path), changed);
        shared.check_auto_lock(later(1)).unwrap();
        assert!(!shared.is_unlocked().unwrap());
    }

    #[test]
    fn settings_cannot_be_changed_while_locked() {
        let shared = unlocked("locked_settings");
        shared.lock().unwrap();
        assert!(shared.save_settings(Settings { idle_lock_minutes: 60, ..Settings::default() }).is_err());
        assert_eq!(shared.settings().unwrap(), Settings::default());
    }

    #[test]
    fn invalid_settings_are_refused_and_the_old_ones_kept() {
        let shared = unlocked("invalid_settings");
        assert!(shared.save_settings(Settings { idle_lock_minutes: 0, ..Settings::default() }).is_err());
        assert_eq!(shared.settings().unwrap(), Settings::default());
    }
}
