//! Windows only: what DLOCK answers its browser extension. The extension's messages arrive through
//! the native messaging host and a named pipe (`browser_pipe.rs`); this file decides the answers.
//!
//! Each browser profile pairs once: the extension makes a random key and sends it in `hello`; an
//! unknown key makes DLOCK ask you (a dialog showing a short code that the extension shows too).
//! Only a SHA-256 fingerprint of approved keys is stored, in `browsers.json` next to the settings.
//! Every other request needs an approved `hello` on the same connection first.
//!
//! The extension only ever gets entries for the page it is on: matching happens here, with the
//! same rules as Android autofill (`dlock_core::autofill`).

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;

use dlock_core::autofill::{self, FieldInfo};
use dlock_core::entries;
use dlock_core::totp;
use dlock_core::vault::VaultError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter, Manager, State};

use crate::clipboard;
use crate::shared::SharedSession;

/// File (next to the vault) listing the approved browsers.
pub const BROWSERS_FILE_NAME: &str = "browsers.json";
/// Event the UI receives when a browser asks to be approved.
const APPROVAL_EVENT: &str = "browser-approval";
/// Longest browser name kept (the extension sends e.g. "Chrome" or "Brave").
const MAX_NAME_CHARS: usize = 40;
/// Most form fields looked at on one page.
const MAX_FIELDS: usize = 500;

/// A browser profile you approved. `key_hash` is the SHA-256 of its key, as hex.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovedBrowser {
    pub name: String,
    pub key_hash: String,
    /// When it was approved, Unix seconds.
    pub added: u64,
}

/// The approval DLOCK is waiting for, as the UI shows it.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalRequest {
    pub browser: String,
    /// Short code the extension shows too, so you can tell it's the same browser.
    pub code: String,
    #[serde(skip)]
    key_hash: String,
}

/// Approved browsers and the pairing in progress.
pub struct Browsers {
    path: PathBuf,
    approved: Mutex<Vec<ApprovedBrowser>>,
    pending: Mutex<Option<ApprovalRequest>>,
    /// Keys refused since DLOCK started (asked again after a restart).
    denied: Mutex<HashSet<String>>,
    /// Why the pipe couldn't be opened, if it couldn't (shown in Settings).
    problem: Mutex<Option<String>>,
}

/// The rest of DLOCK, as far as browser requests need it (the app, or a stand-in in tests).
pub trait Desktop {
    /// Brings DLOCK's window to the front (e.g. to unlock).
    fn show(&self);
    /// Copies a 2FA code (cleared after 30 s).
    fn copy(&self, text: String) -> Result<(), String>;
    /// Tells the UI a browser is waiting for approval.
    fn ask_approval(&self);
}

/// One pipe connection (one open extension popup).
#[derive(Clone, Copy, Debug, Default)]
pub struct Connection {
    approved: bool,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum Request {
    Hello { key: String, browser: String },
    Status,
    Show,
    Matches { url: String },
    Fill { id: String, url: String, fields: Vec<FieldInfo> },
    CopyCode { id: String, url: String },
}

impl Browsers {
    /// Loads the approved browsers from `path`. A missing or damaged file means none are approved.
    pub fn load(path: PathBuf) -> Self {
        let approved = fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        Self {
            path,
            approved: Mutex::new(approved),
            pending: Mutex::new(None),
            denied: Mutex::new(HashSet::new()),
            problem: Mutex::new(None),
        }
    }

    /// Answers one request from the extension (JSON in, JSON out). Never panics on bad input.
    pub fn handle(&self, session: &SharedSession, desktop: &impl Desktop, connection: &mut Connection, request: &[u8]) -> Value {
        let Ok(request) = serde_json::from_slice::<Request>(request) else {
            return error("badRequest");
        };
        let answer = match request {
            Request::Hello { key, browser } => self.hello(desktop, connection, &key, &browser),
            _ if !connection.approved => Err("notApproved".into()),
            Request::Status => session.is_unlocked().map(|unlocked| json!({ "locked": !unlocked })),
            Request::Show => {
                desktop.show();
                Ok(json!({ "shown": true }))
            }
            Request::Matches { url } => matches(session, &url),
            Request::Fill { id, url, fields } => fill(session, &id, &url, &fields),
            Request::CopyCode { id, url } => copy_code(session, desktop, &id, &url),
        };
        answer.unwrap_or_else(|message| error(&message))
    }

    fn hello(&self, desktop: &impl Desktop, connection: &mut Connection, key: &str, browser: &str) -> Result<Value, String> {
        if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("badRequest".into());
        }
        let key_hash = hex(&Sha256::digest(key.to_ascii_lowercase().as_bytes()));
        if lock(&self.approved)?.iter().any(|known| known.key_hash == key_hash) {
            connection.approved = true;
            return Ok(json!({ "pairing": "approved" }));
        }
        if lock(&self.denied)?.contains(&key_hash) {
            return Ok(json!({ "pairing": "denied" }));
        }
        let request = ApprovalRequest { browser: browser_name(browser), code: pairing_code(&key_hash), key_hash };
        let is_new = {
            let mut pending = lock(&self.pending)?;
            let is_new = pending.as_ref() != Some(&request);
            *pending = Some(request);
            is_new
        };
        if is_new {
            desktop.ask_approval();
        }
        Ok(json!({ "pairing": "pending" }))
    }

    /// The browser waiting for approval, if any.
    pub fn pending(&self) -> Result<Option<ApprovalRequest>, String> {
        Ok(lock(&self.pending)?.clone())
    }

    /// Your answer to the waiting browser whose code you were shown: if another browser asked
    /// meanwhile (a different code), nothing is answered. Only while the vault is unlocked, so
    /// nobody can approve a browser without the master password.
    pub fn answer(&self, session: &SharedSession, allow: bool, code: &str, now: u64) -> Result<(), String> {
        require_unlocked(session)?;
        let request = {
            let mut pending = lock(&self.pending)?;
            match pending.take() {
                None => return Ok(()),
                Some(request) if request.code != code => {
                    *pending = Some(request);
                    return Err("Another browser asked meanwhile; check its code again.".into());
                }
                Some(request) => request,
            }
        };
        if allow {
            let mut approved = lock(&self.approved)?;
            approved.push(ApprovedBrowser { name: request.browser, key_hash: request.key_hash, added: now });
            if let Err(err) = self.save(&approved) {
                approved.pop();
                return Err(err);
            }
        } else {
            lock(&self.denied)?.insert(request.key_hash);
        }
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<ApprovedBrowser>, String> {
        Ok(lock(&self.approved)?.clone())
    }

    /// Forgets an approved browser; it has to be approved again. Only while unlocked.
    pub fn remove(&self, session: &SharedSession, key_hash: &str) -> Result<(), String> {
        require_unlocked(session)?;
        let mut approved = lock(&self.approved)?;
        let before = approved.clone();
        approved.retain(|known| known.key_hash != key_hash);
        if let Err(err) = self.save(&approved) {
            *approved = before;
            return Err(err);
        }
        Ok(())
    }

    pub fn set_problem(&self, problem: String) {
        if let Ok(mut current) = self.problem.lock() {
            *current = Some(problem);
        }
    }

    pub fn problem(&self) -> Result<Option<String>, String> {
        Ok(lock(&self.problem)?.clone())
    }

    /// Writes the list to a temporary file first, then renames it over the old one.
    fn save(&self, approved: &[ApprovedBrowser]) -> Result<(), String> {
        let write = || -> io::Result<()> {
            let text = serde_json::to_string_pretty(approved).map_err(io::Error::other)?;
            let temp = self.path.with_extension("json.tmp");
            fs::write(&temp, text)?;
            fs::rename(&temp, &self.path)
        };
        write().map_err(|err| format!("could not save the approved browsers: {err}"))
    }
}

fn matches(session: &SharedSession, url: &str) -> Result<Value, String> {
    let Some(page) = autofill::web_page(url) else {
        return Ok(json!({ "entries": [] }));
    };
    let session = session.session()?;
    let vault = session.vault().map_err(vault_error)?;
    Ok(json!({ "entries": autofill::find_web_matches(vault, &page) }))
}

/// The fields to fill and the values for the picked entry, only if it belongs to the page.
fn fill(session: &SharedSession, id: &str, url: &str, fields: &[FieldInfo]) -> Result<Value, String> {
    if fields.len() > MAX_FIELDS {
        return Err("badRequest".into());
    }
    let now = totp::unix_now().map_err(|err| err.to_string())?;
    let answer = {
        let guard = session.session()?;
        let vault = guard.vault().map_err(vault_error)?;
        if !autofill::entry_matches_web(vault, id, &page_of(url)?).map_err(vault_error)? {
            return Err("noMatch".into());
        }
        let values = autofill::fill_values(vault, id, now).map_err(vault_error)?;
        json!({ "fields": autofill::classify(fields), "values": values })
    };
    session.note_activity()?;
    Ok(answer)
}

/// Copies the entry's current 2FA code, only if the entry belongs to the page.
fn copy_code(session: &SharedSession, desktop: &impl Desktop, id: &str, url: &str) -> Result<Value, String> {
    let now = totp::unix_now().map_err(|err| err.to_string())?;
    let code = {
        let guard = session.session()?;
        let vault = guard.vault().map_err(vault_error)?;
        if !autofill::entry_matches_web(vault, id, &page_of(url)?).map_err(vault_error)? {
            return Err("noMatch".into());
        }
        entries::otp_code(vault, id, now).map_err(vault_error)?.code
    };
    desktop.copy(code)?;
    session.note_activity()?;
    Ok(json!({ "copied": true }))
}

/// The page an entry's values are asked for.
fn page_of(url: &str) -> Result<autofill::WebPage, String> {
    autofill::web_page(url).ok_or_else(|| "noMatch".to_string())
}

fn require_unlocked(session: &SharedSession) -> Result<(), String> {
    if session.is_unlocked()? { Ok(()) } else { Err(VaultError::Locked.to_string()) }
}

/// Locked vaults get a fixed code the extension recognises; other errors are secret-free texts.
fn vault_error(err: VaultError) -> String {
    match err {
        VaultError::Locked => "locked".into(),
        other => other.to_string(),
    }
}

fn error(message: &str) -> Value {
    json!({ "error": message })
}

fn browser_name(name: &str) -> String {
    let name: String = name.trim().chars().filter(|c| !c.is_control()).take(MAX_NAME_CHARS).collect();
    if name.is_empty() { "Browser".into() } else { name }
}

/// "ABC-123": the first 6 hex digits of the key's fingerprint, upper case. The extension works it
/// out the same way from its key.
fn pairing_code(key_hash: &str) -> String {
    let code = key_hash[..6].to_ascii_uppercase();
    format!("{}-{}", &code[..3], &code[3..])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn lock<T>(mutex: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, String> {
    mutex.lock().map_err(|_| "internal error: browser state is unavailable".to_string())
}

impl Desktop for AppHandle {
    fn show(&self) {
        if let Some(window) = self.get_webview_window("main") {
            // Windows may only flash DLOCK in the taskbar instead of switching to it.
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        }
    }

    fn copy(&self, text: String) -> Result<(), String> {
        clipboard::copy_secret(self, text)
    }

    fn ask_approval(&self) {
        // The UI also asks for the pending approval when it opens or unlocks.
        let _ = self.emit(APPROVAL_EVENT, ());
        self.show();
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowsersStatus {
    browsers: Vec<ApprovedBrowser>,
    /// Why browsers can't connect right now, if they can't.
    problem: Option<String>,
}

#[tauri::command]
pub async fn pending_browser_approval(browsers: State<'_, Browsers>) -> Result<Option<ApprovalRequest>, String> {
    browsers.pending()
}

#[tauri::command]
pub async fn answer_browser_approval(
    browsers: State<'_, Browsers>,
    vault: State<'_, crate::commands::VaultState>,
    allow: bool,
    code: String,
) -> Result<(), String> {
    browsers.answer(vault.0, allow, &code, totp::unix_now().map_err(|err| err.to_string())?)
}

#[tauri::command]
pub async fn list_browsers(browsers: State<'_, Browsers>) -> Result<BrowsersStatus, String> {
    Ok(BrowsersStatus { browsers: browsers.list()?, problem: browsers.problem()? })
}

#[tauri::command]
pub async fn remove_browser(
    browsers: State<'_, Browsers>,
    vault: State<'_, crate::commands::VaultState>,
    key_hash: String,
) -> Result<(), String> {
    browsers.remove(vault.0, &key_hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::path::Path;

    use dlock_core::SecretString;
    use dlock_core::entries::{EntryInput, OtpChange, create_entry};
    use dlock_core::session::Session;
    use dlock_core::vault::KdfParams;

    use crate::shared::VAULT_FILE_NAME;

    const PASSWORD: &str = "Test123!";
    const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const OTHER_KEY: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
    /// A fake TOTP key (RFC 6238 test secret).
    const OTP_LINK: &str = "otpauth://totp/Example:test@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example";

    #[derive(Default)]
    struct FakeDesktop {
        shown: Cell<usize>,
        asked: Cell<usize>,
        copied: RefCell<Vec<String>>,
    }

    impl Desktop for FakeDesktop {
        fn show(&self) {
            self.shown.set(self.shown.get() + 1);
        }
        fn copy(&self, text: String) -> Result<(), String> {
            self.copied.borrow_mut().push(text);
            Ok(())
        }
        fn ask_approval(&self) {
            self.asked.set(self.asked.get() + 1);
        }
    }

    struct Setup {
        session: SharedSession,
        browsers: Browsers,
        desktop: FakeDesktop,
        dir: PathBuf,
        id: String,
    }

    impl Setup {
        /// An unlocked vault with one entry for example.com (with 2FA) and no approved browsers.
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join("dlock-app-tests").join(format!("browser-{name}"));
            if dir.exists() {
                fs::remove_dir_all(&dir).unwrap();
            }
            fs::create_dir_all(&dir).unwrap();
            let fast = KdfParams { iterations: 1, memory_bytes: 1024 * 1024, parallelism: 1 };
            Session::create(dir.join(VAULT_FILE_NAME), SecretString::from(PASSWORD), &fast).unwrap();
            let session = SharedSession::new();
            session.init(&dir).unwrap();
            session.unlock(PASSWORD.into()).unwrap();
            let input = EntryInput {
                title: "Example".into(),
                username: "test@example.com".into(),
                password: Some("Test123!".into()),
                url: "https://example.com".into(),
                notes: String::new(),
                tags: Vec::new(),
                otp: OtpChange::Link { link: OTP_LINK.into() },
            };
            let id = session.session().unwrap().edit(|db| create_entry(db, &input)).unwrap();
            let browsers = Browsers::load(dir.join(BROWSERS_FILE_NAME));
            Self { session, browsers, desktop: FakeDesktop::default(), dir, id }
        }

        fn send(&self, connection: &mut Connection, request: Value) -> Value {
            self.browsers.handle(&self.session, &self.desktop, connection, request.to_string().as_bytes())
        }

        /// A connection that has said hello with an approved key.
        fn approved(&self) -> Connection {
            let mut connection = Connection::default();
            self.send(&mut connection, json!({ "type": "hello", "key": KEY, "browser": "Chrome" }));
            self.browsers.answer(&self.session, true, &self.shown_code(), 1).unwrap();
            assert_eq!(self.send(&mut connection, hello(KEY)), json!({ "pairing": "approved" }));
            connection
        }

        /// The code the approval dialog shows for the waiting browser.
        fn shown_code(&self) -> String {
            self.browsers.pending().unwrap().unwrap().code
        }
    }

    fn hello(key: &str) -> Value {
        json!({ "type": "hello", "key": key, "browser": "Chrome" })
    }

    fn file(dir: &Path) -> PathBuf {
        dir.join(BROWSERS_FILE_NAME)
    }

    #[test]
    fn an_unknown_browser_waits_for_approval_and_nothing_else_works() {
        let setup = Setup::new("pending");
        let mut connection = Connection::default();
        assert_eq!(setup.send(&mut connection, hello(KEY)), json!({ "pairing": "pending" }));
        // Asking again while waiting doesn't open a second dialog.
        setup.send(&mut connection, hello(KEY));
        assert_eq!(setup.desktop.asked.get(), 1);
        let pending = setup.browsers.pending().unwrap().unwrap();
        assert_eq!(pending.browser, "Chrome");
        assert_eq!(pending.code.len(), 7);
        for request in [
            json!({ "type": "status" }),
            json!({ "type": "show" }),
            json!({ "type": "matches", "url": "https://example.com" }),
        ] {
            assert_eq!(setup.send(&mut connection, request), json!({ "error": "notApproved" }));
        }
        assert_eq!(setup.desktop.shown.get(), 0);
    }

    #[test]
    fn approving_saves_only_a_fingerprint_and_survives_a_restart() {
        let setup = Setup::new("approve");
        setup.approved();
        let saved = fs::read_to_string(file(&setup.dir)).unwrap();
        assert!(!saved.contains(KEY));
        assert!(setup.browsers.pending().unwrap().is_none());

        let reloaded = Browsers::load(file(&setup.dir));
        let mut connection = Connection::default();
        let answer = reloaded.handle(&setup.session, &setup.desktop, &mut connection, hello(KEY).to_string().as_bytes());
        assert_eq!(answer, json!({ "pairing": "approved" }));
        assert_eq!(reloaded.list().unwrap()[0].name, "Chrome");
    }

    #[test]
    fn denied_browsers_stay_denied_until_restart() {
        let setup = Setup::new("deny");
        let mut connection = Connection::default();
        setup.send(&mut connection, hello(KEY));
        setup.browsers.answer(&setup.session, false, &setup.shown_code(), 1).unwrap();
        assert_eq!(setup.send(&mut connection, hello(KEY)), json!({ "pairing": "denied" }));
        assert!(!file(&setup.dir).exists());
    }

    #[test]
    fn only_the_browser_whose_code_was_shown_is_answered() {
        let setup = Setup::new("swapped");
        let mut connection = Connection::default();
        setup.send(&mut connection, hello(KEY));
        let shown = setup.shown_code();
        // Another program asks just before Allow is clicked.
        let other_key = "b".repeat(64);
        setup.send(&mut Connection::default(), hello(&other_key));
        assert!(setup.browsers.answer(&setup.session, true, &shown, 1).is_err());
        assert!(setup.browsers.list().unwrap().is_empty(), "nothing approved");
        assert_ne!(setup.shown_code(), shown, "the newer request still waits, with its own code");
    }

    #[test]
    fn approving_or_removing_needs_an_unlocked_vault() {
        let setup = Setup::new("locked_answer");
        let mut connection = Connection::default();
        setup.send(&mut connection, hello(KEY));
        let shown = setup.shown_code();
        setup.session.lock().unwrap();
        assert!(setup.browsers.answer(&setup.session, true, &shown, 1).is_err());
        assert!(setup.browsers.pending().unwrap().is_some());
        assert!(setup.browsers.remove(&setup.session, "any").is_err());
    }

    #[test]
    fn removed_browsers_must_be_approved_again() {
        let setup = Setup::new("remove");
        setup.approved();
        let hash = setup.browsers.list().unwrap()[0].key_hash.clone();
        setup.browsers.remove(&setup.session, &hash).unwrap();
        assert!(Browsers::load(file(&setup.dir)).list().unwrap().is_empty());
        let mut connection = Connection::default();
        assert_eq!(setup.send(&mut connection, hello(KEY)), json!({ "pairing": "pending" }));
    }

    #[test]
    fn another_key_is_another_browser() {
        let setup = Setup::new("other_key");
        setup.approved();
        let mut connection = Connection::default();
        assert_eq!(setup.send(&mut connection, hello(OTHER_KEY)), json!({ "pairing": "pending" }));
    }

    #[test]
    fn bad_requests_are_refused() {
        let setup = Setup::new("bad");
        let mut connection = Connection::default();
        assert_eq!(setup.send(&mut connection, hello("short")), json!({ "error": "badRequest" }));
        assert_eq!(setup.send(&mut connection, hello(&"g".repeat(64))), json!({ "error": "badRequest" }));
        assert_eq!(setup.send(&mut connection, json!({ "type": "unknown" })), json!({ "error": "badRequest" }));
        let answer = setup.browsers.handle(&setup.session, &setup.desktop, &mut connection, b"not json");
        assert_eq!(answer, json!({ "error": "badRequest" }));
    }

    #[test]
    fn matches_carry_no_passwords_and_only_fit_the_page() {
        let setup = Setup::new("matches");
        let mut connection = setup.approved();
        let answer = setup.send(&mut connection, json!({ "type": "matches", "url": "https://login.example.com/x" }));
        assert_eq!(answer["entries"][0]["title"], "Example");
        assert_eq!(answer["entries"][0]["hasOtp"], true);
        assert!(!answer.to_string().contains("Test123!"));
        for url in ["https://example.net", "chrome://settings", "file:///C:/x.html"] {
            let answer = setup.send(&mut connection, json!({ "type": "matches", "url": url }));
            assert_eq!(answer, json!({ "entries": [] }));
        }
    }

    #[test]
    fn fill_gives_fields_and_values_only_for_the_matching_page() {
        let setup = Setup::new("fill");
        let mut connection = setup.approved();
        let fields = json!([
            { "htmlType": "email", "isText": true },
            { "htmlType": "password", "isText": true }
        ]);
        let answer = setup.send(
            &mut connection,
            json!({ "type": "fill", "id": setup.id, "url": "https://example.com/login", "fields": fields }),
        );
        assert_eq!(answer["fields"], json!({ "username": 0, "passwords": [1], "otp": null }));
        assert_eq!(answer["values"]["password"], "Test123!");
        assert_eq!(answer["values"]["otp"].as_str().map(str::len), Some(6));

        let elsewhere = setup.send(
            &mut connection,
            json!({ "type": "fill", "id": setup.id, "url": "https://example.com.evil.net/", "fields": fields }),
        );
        assert_eq!(elsewhere, json!({ "error": "noMatch" }));
    }

    #[test]
    fn copy_code_copies_only_for_the_matching_page() {
        let setup = Setup::new("copy");
        let mut connection = setup.approved();
        let request = |url: &str| json!({ "type": "copyCode", "id": setup.id, "url": url });
        assert_eq!(setup.send(&mut connection, request("https://example.net")), json!({ "error": "noMatch" }));
        assert!(setup.desktop.copied.borrow().is_empty());
        assert_eq!(setup.send(&mut connection, request("https://example.com")), json!({ "copied": true }));
        assert_eq!(setup.desktop.copied.borrow()[0].len(), 6);
    }

    #[test]
    fn a_locked_vault_is_reported_and_show_brings_dlock_up() {
        let setup = Setup::new("locked");
        let mut connection = setup.approved();
        setup.session.lock().unwrap();
        assert_eq!(setup.send(&mut connection, json!({ "type": "status" })), json!({ "locked": true }));
        let answer = setup.send(&mut connection, json!({ "type": "matches", "url": "https://example.com" }));
        assert_eq!(answer, json!({ "error": "locked" }));
        setup.send(&mut connection, json!({ "type": "show" }));
        assert_eq!(setup.desktop.shown.get(), 1);
    }

    #[test]
    fn pairing_codes_and_names_are_tidy() {
        // The extension's tests check the same value (pairing.test.ts).
        assert_eq!(pairing_code(&hex(&Sha256::digest(KEY.as_bytes()))), "2A8-ABF");
        assert_eq!(browser_name("  Brave\n "), "Brave");
        assert_eq!(browser_name(""), "Browser");
        assert_eq!(browser_name(&"x".repeat(100)).len(), MAX_NAME_CHARS);
    }
}
