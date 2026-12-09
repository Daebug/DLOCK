//! Sharing commands (Windows and Android): send chosen entries once to another DLOCK on the same
//! Wi-Fi, or receive them. The entries travel as a separate `.kdbx` locked with its own share
//! password ([`dlock_core::share`]); the link adds a second layer keyed by the QR's one-time code.
//!
//! The device showing the QR waits for one connection on a free port for a few minutes; the device
//! that scans it connects. Windows can't scan a phone's screen, so it always shows the QR (or uses a
//! file). Nothing about the other device is stored; everything here is dropped on lock.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use dlock_core::join::{self, JoinPreview};
use dlock_core::pairing::{self, QrMatrix};
use dlock_core::share::{self, Direction, ShareOffer};
use dlock_core::sync_link::{kind, Link, LinkError, PairingSecret};
use dlock_core::vault::{self, KdfParams};
use dlock_core::Database;
use serde::Serialize;
use tauri::{AppHandle, Manager, State};

use crate::commands::VaultState;
use crate::sync;

/// How long a share QR stays valid.
const OFFER_VALID: Duration = Duration::from_secs(5 * 60);
/// The shortest share password accepted (it alone protects a saved share file).
const MIN_SHARE_PASSWORD_CHARS: usize = 12;
/// How often the waiting side checks for a connection or a cancel.
const POLL_EVERY: Duration = Duration::from_millis(200);

/// What the sharing screen shows about the current exchange.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ShareStatus {
    /// Nothing going on.
    #[default]
    Idle,
    /// A QR is shown and nobody has connected yet.
    Waiting,
    /// The share was sent to the other device.
    Sent,
    /// A share arrived and waits for its share password.
    Received,
    Failed { message: String },
}

/// The QR to show and how many seconds it stays valid.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareQr {
    qr: QrMatrix,
    valid_for: u64,
}

#[derive(Default)]
struct Inner {
    /// The share file built from the chosen entries, until it's sent or saved (encrypted with the
    /// share password).
    outgoing: Option<Vec<u8>>,
    /// A received share file, until it's opened with its password.
    received: Option<Vec<u8>>,
    /// The opened share between the preview and "Add" (decrypted: dropped on lock).
    opened: Option<Database>,
    status: ShareStatus,
}

#[derive(Default)]
pub struct ShareState {
    inner: Mutex<Inner>,
    /// Counts offers, so a waiting thread from an older QR stops and never changes a newer one.
    offer: AtomicU64,
}

impl ShareState {
    fn locked(&self) -> Result<MutexGuard<'_, Inner>, String> {
        self.inner.lock().map_err(|_| "internal error: sharing state is unavailable".to_string())
    }

    /// Stops any QR being shown and forgets everything (Cancel, and on lock).
    pub fn clear(&self) {
        self.offer.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut inner) = self.inner.lock() {
            *inner = Inner::default();
        }
    }

    fn prepare(&self, bytes: Vec<u8>) -> Result<(), String> {
        self.clear();
        self.locked()?.outgoing = Some(bytes);
        Ok(())
    }

    /// Starts a new offer; sending needs a prepared share. Returns the offer's number.
    fn begin_offer(&self, direction: Direction) -> Result<u64, String> {
        let mut inner = self.locked()?;
        if direction == Direction::Send && inner.outgoing.is_none() {
            return Err(NOTHING_TO_SEND.to_string());
        }
        if direction == Direction::Receive {
            inner.received = None;
            inner.opened = None;
        }
        inner.status = ShareStatus::Waiting;
        Ok(self.offer.fetch_add(1, Ordering::SeqCst) + 1)
    }

    fn is_current(&self, offer: u64) -> bool {
        self.offer.load(Ordering::SeqCst) == offer
    }

    /// Waits on `listener` for the device that scanned the QR, until `deadline`. Connections
    /// without the QR's code are dropped and the wait goes on; the first real exchange ends it.
    fn serve(&self, offer: u64, listener: &TcpListener, secret: &PairingSecret, direction: Direction, deadline: Instant) {
        let result = loop {
            if !self.is_current(offer) {
                return;
            }
            if Instant::now() >= deadline {
                break Err("The QR code expired. Show a new one.".to_string());
            }
            match listener.accept() {
                Ok((stream, _)) => match self.answer(stream, secret, direction) {
                    Err(Exchange::Handshake) => continue,
                    Err(Exchange::Failed(message)) => break Err(message),
                    Ok(status) => break Ok(status),
                },
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(POLL_EVERY),
                Err(_) => break Err(CONNECTION_FAILED.to_string()),
            }
        };
        if let Ok(mut inner) = self.locked()
            && self.is_current(offer)
        {
            inner.status = result.unwrap_or_else(|message| ShareStatus::Failed { message });
        }
    }

    /// The QR side of one exchange.
    fn answer(&self, stream: TcpStream, secret: &PairingSecret, direction: Direction) -> Result<ShareStatus, Exchange> {
        stream.set_nonblocking(false).map_err(|_| Exchange::Failed(CONNECTION_FAILED.into()))?;
        let mut link = Link::share_accept(stream, secret).map_err(|_| Exchange::Handshake)?;
        let failed = |_: LinkError| Exchange::Failed(CONNECTION_FAILED.into());
        match direction {
            Direction::Send => {
                let (asked, _) = link.recv().map_err(failed)?;
                if asked != kind::HELLO {
                    return Err(Exchange::Failed(OTHER_VERSION.into()));
                }
                let bytes = self.locked().map_err(Exchange::Failed)?.outgoing.clone();
                link.send(kind::SHARE, &bytes.ok_or(Exchange::Failed(NOTHING_TO_SEND.into()))?).map_err(failed)?;
                link.recv().map_err(failed)?;
                self.locked().map_err(Exchange::Failed)?.outgoing = None;
                Ok(ShareStatus::Sent)
            }
            Direction::Receive => {
                let (what, bytes) = link.recv().map_err(failed)?;
                self.keep_received(what, bytes).map_err(Exchange::Failed)?;
                // The share is kept even if this last message doesn't arrive.
                let _ = link.send(kind::DONE, &[]);
                Ok(ShareStatus::Received)
            }
        }
    }

    /// The scanning side: does the other half of what the QR's device does.
    fn connect(&self, offer: &ShareOffer) -> Result<ShareStatus, String> {
        let address: SocketAddr =
            offer.address.parse().map_err(|_| "The sharing QR code is damaged.".to_string())?;
        let outgoing = self.locked()?.outgoing.clone();
        if offer.direction == Direction::Receive && outgoing.is_none() {
            return Err(NOTHING_TO_SEND.to_string());
        }
        let mut link = Link::share_connect(address, &offer.secret).map_err(|err| scan_error(&err, &offer.name))?;
        let failed = |err: LinkError| scan_error(&err, &offer.name);
        let status = match (offer.direction, outgoing) {
            (Direction::Send, _) => {
                link.send(kind::HELLO, &[]).map_err(failed)?;
                let (what, bytes) = link.recv().map_err(failed)?;
                self.keep_received(what, bytes)?;
                let _ = link.send(kind::DONE, &[]);
                ShareStatus::Received
            }
            (Direction::Receive, Some(bytes)) => {
                link.send(kind::SHARE, &bytes).map_err(failed)?;
                link.recv().map_err(failed)?;
                self.locked()?.outgoing = None;
                ShareStatus::Sent
            }
            (Direction::Receive, None) => return Err(NOTHING_TO_SEND.to_string()),
        };
        self.locked()?.status = status.clone();
        Ok(status)
    }

    fn keep_received(&self, what: u8, bytes: Vec<u8>) -> Result<(), String> {
        if what != kind::SHARE {
            return Err(OTHER_VERSION.to_string());
        }
        if !vault::looks_like_kdbx(&bytes) {
            return Err("What arrived isn't a shared DLOCK file.".to_string());
        }
        if bytes.len() > share::MAX_SHARE_BYTES {
            return Err(TOO_LARGE.to_string());
        }
        let mut inner = self.locked()?;
        inner.received = Some(bytes);
        inner.opened = None;
        Ok(())
    }

    fn status(&self) -> Result<ShareStatus, String> {
        Ok(self.locked()?.status.clone())
    }

    /// Opens the received share with its password. Holds no lock meanwhile (opening takes the
    /// share's key-derivation time), so locking DLOCK never waits for it. Returns the offer number
    /// it was opened under, for [`Self::keep_opened`].
    fn open_received(&self, password: &str) -> Result<(u64, Database), String> {
        let (offer, bytes) = {
            let inner = self.locked()?;
            (self.offer.load(Ordering::SeqCst), inner.received.clone().ok_or(NOTHING_RECEIVED)?)
        };
        let share = share::open_share(&bytes, password).map_err(|err| match err {
            dlock_core::vault::VaultError::WrongPassword | dlock_core::vault::VaultError::EmptyPassword => {
                "Wrong share password. Ask the person who shared it.".to_string()
            }
            other => other.to_string(),
        })?;
        Ok((offer, share))
    }

    /// Previews the opened share against `vault` and keeps it for "Add", unless sharing was
    /// cleared (Cancel, lock) while it was opening.
    fn keep_opened(&self, offer: u64, vault: &Database, share: Database) -> Result<JoinPreview, String> {
        let preview = join::preview(vault, &share).map_err(|err| err.to_string())?;
        let mut inner = self.locked()?;
        if !self.is_current(offer) || inner.received.is_none() {
            return Err(NOTHING_RECEIVED.to_string());
        }
        inner.opened = Some(share);
        Ok(preview)
    }
}

/// How one incoming connection went: a failed handshake (not the device with the QR) keeps the QR
/// waiting; anything after it ends the offer.
enum Exchange {
    Handshake,
    Failed(String),
}

const NOTHING_TO_SEND: &str = "Choose the entries and the share password first.";
const NOTHING_RECEIVED: &str = "Nothing has been received yet.";
const TOO_LARGE: &str = "This file is too large to be shared entries.";
const CONNECTION_FAILED: &str = "The connection broke off. Try again.";
const OTHER_VERSION: &str = "The other device sent something DLOCK doesn't understand; update DLOCK on both devices.";

fn scan_error(err: &LinkError, name: &str) -> String {
    match err {
        LinkError::Io(_) => format!(
            "Can't reach {name}. Check that both devices are on the same Wi-Fi, the QR code is still shown, and on \
             Windows that the firewall allows DLOCK on private networks."
        ),
        LinkError::Noise(_) => "This QR code was already used or has expired. Show a new one.".to_string(),
        other => other.to_string(),
    }
}

/// This device's name as the other screen shows it.
fn device_name() -> String {
    if cfg!(target_os = "android") { "DLOCK on Android".to_string() } else { sync::laptop_name() }
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|_| "internal error: the task stopped unexpectedly".to_string())?
}

// --- Commands ---

/// Builds the share from the chosen entries, locked with `password` (Argon2, so it takes a moment).
/// Returns how many entries it holds.
#[tauri::command]
pub async fn prepare_share(app: AppHandle, ids: Vec<String>, password: String) -> Result<usize, String> {
    if password.chars().count() < MIN_SHARE_PASSWORD_CHARS {
        return Err(format!("Use a share password of at least {MIN_SHARE_PASSWORD_CHARS} characters."));
    }
    blocking(move || {
        let bytes = {
            let vault_state = app.state::<VaultState>();
            let session = vault_state.session()?;
            let vault = session.vault().map_err(|err| err.to_string())?;
            share::build_share(vault, &ids, &password, &KdfParams::default()).map_err(|err| err.to_string())?
        };
        app.state::<ShareState>().prepare(bytes)?;
        Ok(ids.len())
    })
    .await
}

/// Shows a share QR and waits (in the background) for the other device: with `send`, to send the
/// prepared share to it; with `receive`, to get one from it.
#[tauri::command]
pub async fn show_share_qr(app: AppHandle, direction: Direction) -> Result<ShareQr, String> {
    if !app.state::<VaultState>().session()?.is_unlocked() {
        return Err("the vault is locked".to_string());
    }
    let listener = TcpListener::bind("0.0.0.0:0").map_err(|err| format!("DLOCK couldn't wait for a connection: {err}"))?;
    listener.set_nonblocking(true).map_err(|err| err.to_string())?;
    let port = listener.local_addr().map_err(|err| err.to_string())?.port();
    let address = SocketAddr::new(sync::local_ip()?, port).to_string();
    let secret = share::new_secret().map_err(|err| err.to_string())?;
    let offer = ShareOffer { direction, secret, address, name: device_name() };
    let qr = pairing::qr_matrix(&offer.to_qr_text()).map_err(|err| err.to_string())?;

    let number = app.state::<ShareState>().begin_offer(direction)?;
    let deadline = Instant::now() + OFFER_VALID;
    thread::Builder::new()
        .name("dlock-share".into())
        .spawn(move || app.state::<ShareState>().serve(number, &listener, &secret, direction, deadline))
        .map_err(|err| err.to_string())?;
    Ok(ShareQr { qr, valid_for: OFFER_VALID.as_secs() })
}

#[tauri::command]
pub async fn share_status(state: State<'_, ShareState>) -> Result<ShareStatus, String> {
    state.status()
}

/// After scanning another device's share QR: receives its share, or sends the prepared one.
/// `doing` is what this device's screen is for; a QR from a device doing the same is refused.
#[tauri::command]
pub async fn scan_share_qr(app: AppHandle, qr: String, doing: Direction) -> Result<ShareStatus, String> {
    let offer = ShareOffer::from_qr_text(&qr).map_err(|err| err.to_string())?;
    if offer.direction == doing {
        return Err(match doing {
            Direction::Send => "That device is sending too. On it, choose Receive and show its code.",
            Direction::Receive => "That device is waiting to receive too. On it, choose the entries to share.",
        }
        .to_string());
    }
    blocking(move || app.state::<ShareState>().connect(&offer)).await
}

/// Opens the received share with its share password; returns what adding it would do.
#[tauri::command]
pub async fn preview_share(app: AppHandle, password: String) -> Result<JoinPreview, String> {
    blocking(move || {
        let share_state = app.state::<ShareState>();
        let (offer, share) = share_state.open_received(&password)?;
        let vault_state = app.state::<VaultState>();
        let session = vault_state.session()?;
        let vault = session.vault().map_err(|err| err.to_string())?;
        share_state.keep_opened(offer, vault, share)
    })
    .await
}

/// Adds the previewed share's entries to the vault (add-only, saved with backups) and forgets it.
#[tauri::command]
pub async fn add_shared_entries(app: AppHandle) -> Result<JoinPreview, String> {
    blocking(move || {
        let share_state = app.state::<ShareState>();
        let opened = share_state.locked()?.opened.take().ok_or(NOTHING_RECEIVED)?;
        let vault_state = app.state::<VaultState>();
        let mut session = vault_state.session()?;
        match session.edit(|db| Ok(join::apply(db, &opened)?)) {
            Ok(result) => {
                share_state.clear();
                Ok(result)
            }
            Err(err) => {
                // Kept, so "Add" can be tried again without the share password.
                share_state.locked()?.opened = Some(opened);
                Err(err.to_string())
            }
        }
    })
    .await
}

/// Stops a QR being shown and forgets any share on this device.
#[tauri::command]
pub async fn cancel_share(state: State<'_, ShareState>) -> Result<(), String> {
    state.clear();
    Ok(())
}

/// Windows: saves the prepared share as a `.kdbx` file (it opens with the share password in DLOCK,
/// KeePassXC or KeePassDX). `None` if the dialog was closed.
#[cfg(windows)]
#[tauri::command]
pub async fn save_share_file(app: AppHandle, today: String) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;
    let bytes = app.state::<ShareState>().locked()?.outgoing.clone().ok_or(NOTHING_TO_SEND)?;
    blocking(move || {
        let mut dialog = app
            .dialog()
            .file()
            .set_title("Save the shared entries")
            .set_file_name(crate::import::dated_file_name("DLOCK-share", &today, "kdbx"))
            .add_filter("KeePass vault", &["kdbx"]);
        if let Some(window) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&window);
        }
        let Some(chosen) = dialog.blocking_save_file() else {
            return Ok(None);
        };
        let path = chosen.into_path().map_err(|_| "DLOCK can only save to a folder or drive".to_string())?;
        if path == app.state::<VaultState>().session()?.path() {
            return Err("Choose another place than the vault itself.".to_string());
        }
        std::fs::write(&path, &bytes).map_err(|err| format!("The file couldn't be written: {err}"))?;
        Ok(Some(path.display().to_string()))
    })
    .await
}

/// Windows: picks a shared `.kdbx` file to receive (then its share password is asked). `false` if
/// the dialog was closed.
#[cfg(windows)]
#[tauri::command]
pub async fn open_share_file(app: AppHandle) -> Result<bool, String> {
    use tauri_plugin_dialog::DialogExt;
    blocking(move || {
        let mut dialog = app.dialog().file().set_title("Open shared entries").add_filter("KeePass vault", &["kdbx"]);
        if let Some(window) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&window);
        }
        let Some(chosen) = dialog.blocking_pick_file() else {
            return Ok(false);
        };
        let path = chosen.into_path().map_err(|_| "DLOCK can only open a file from a folder".to_string())?;
        let size = std::fs::metadata(&path).map_err(|err| err.to_string())?.len();
        if size > share::MAX_SHARE_BYTES as u64 {
            return Err(TOO_LARGE.to_string());
        }
        let bytes = std::fs::read(&path).map_err(|err| format!("The file couldn't be read: {err}"))?;
        let state = app.state::<ShareState>();
        state.clear();
        state.keep_received(kind::SHARE, bytes)?;
        state.locked()?.status = ShareStatus::Received;
        Ok(true)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use dlock_core::entries::{self, EntryInput, OtpChange};
    use dlock_core::join::JoinStatus;

    const SHARE_PASSWORD: &str = "fake-share-pass-phrase";

    fn fast_kdf() -> KdfParams {
        KdfParams { iterations: 1, memory_bytes: 1024 * 1024, parallelism: 1 }
    }

    fn vault_with(title: &str) -> (Database, String) {
        let mut db = vault::new_database(&fast_kdf());
        let input = EntryInput {
            title: title.into(),
            username: "test@example.com".into(),
            password: Some("Test123!".into()),
            url: "https://example.com".into(),
            notes: String::new(),
            tags: Vec::new(),
            otp: OtpChange::Keep,
        };
        let id = entries::create_entry(&mut db, &input).expect("create");
        (db, id)
    }

    fn share_bytes() -> Vec<u8> {
        let (db, id) = vault_with("Streaming");
        share::build_share(&db, &[id], SHARE_PASSWORD, &fast_kdf()).expect("share")
    }

    /// Starts an offer like `show_share_qr`, on loopback; returns the QR's contents.
    fn show(state: &Arc<ShareState>, direction: Direction, valid: Duration) -> ShareOffer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("non-blocking");
        let address = listener.local_addr().expect("address").to_string();
        let secret = share::new_secret().expect("secret");
        let number = state.begin_offer(direction).expect("offer");
        let waiting = Arc::clone(state);
        let deadline = Instant::now() + valid;
        thread::spawn(move || waiting.serve(number, &listener, &secret, direction, deadline));
        ShareOffer { direction, secret, address, name: "Test laptop".into() }
    }

    fn wait_until_done(state: &ShareState) -> ShareStatus {
        for _ in 0..100 {
            let status = state.status().expect("status");
            if status != ShareStatus::Waiting {
                return status;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("still waiting");
    }

    #[test]
    fn the_qr_side_sends_and_the_scanning_side_receives_and_previews() {
        let sender = Arc::new(ShareState::default());
        sender.prepare(share_bytes()).expect("prepare");
        let offer = show(&sender, Direction::Send, OFFER_VALID);
        let receiver = ShareState::default();

        assert_eq!(receiver.connect(&offer), Ok(ShareStatus::Received));
        assert_eq!(wait_until_done(&sender), ShareStatus::Sent);
        assert!(sender.locked().unwrap().outgoing.is_none(), "sent once, then forgotten");

        let mine = vault::new_database(&fast_kdf());
        assert_eq!(
            receiver.open_received("Wrong-pass").err(),
            Some("Wrong share password. Ask the person who shared it.".to_string())
        );
        let (offer, share) = receiver.open_received(SHARE_PASSWORD).expect("open");
        let preview = receiver.keep_opened(offer, &mine, share).expect("preview");
        assert_eq!(preview.rows.len(), 1);
        assert_eq!((preview.rows[0].title.as_str(), preview.rows[0].status), ("Streaming", JoinStatus::New));
        assert!(receiver.locked().unwrap().opened.is_some());
    }

    #[test]
    fn a_share_opened_while_sharing_was_cleared_is_not_kept() {
        let receiver = ShareState::default();
        receiver.keep_received(kind::SHARE, share_bytes()).expect("received");
        let (offer, share) = receiver.open_received(SHARE_PASSWORD).expect("open");
        receiver.clear(); // DLOCK locked while the share was opening
        let mine = vault::new_database(&fast_kdf());
        assert_eq!(receiver.keep_opened(offer, &mine, share).err(), Some(NOTHING_RECEIVED.to_string()));
        assert!(receiver.locked().unwrap().opened.is_none());
    }

    #[test]
    fn the_qr_side_receives_from_the_scanning_side() {
        let receiver = Arc::new(ShareState::default());
        let offer = show(&receiver, Direction::Receive, OFFER_VALID);
        let sender = ShareState::default();
        assert_eq!(sender.connect(&offer), Err(NOTHING_TO_SEND.to_string()), "nothing prepared yet");
        sender.prepare(share_bytes()).expect("prepare");

        assert_eq!(sender.connect(&offer), Ok(ShareStatus::Sent));
        assert_eq!(wait_until_done(&receiver), ShareStatus::Received);
        assert!(receiver.locked().unwrap().received.is_some());
    }

    #[test]
    fn a_device_without_the_code_is_ignored_and_the_qr_keeps_waiting() {
        let sender = Arc::new(ShareState::default());
        sender.prepare(share_bytes()).expect("prepare");
        let offer = show(&sender, Direction::Send, OFFER_VALID);
        let intruder = ShareOffer { secret: [1; 32], ..offer.clone() };

        assert!(ShareState::default().connect(&intruder).is_err());
        assert_eq!(sender.status(), Ok(ShareStatus::Waiting));
        assert_eq!(ShareState::default().connect(&offer), Ok(ShareStatus::Received));
        assert_eq!(wait_until_done(&sender), ShareStatus::Sent);
    }

    #[test]
    fn cancel_and_expiry_end_the_offer() {
        let sender = Arc::new(ShareState::default());
        sender.prepare(share_bytes()).expect("prepare");
        let offer = show(&sender, Direction::Send, OFFER_VALID);
        sender.clear();
        assert_eq!(sender.status(), Ok(ShareStatus::Idle));
        assert!(sender.locked().unwrap().outgoing.is_none());
        thread::sleep(POLL_EVERY * 2);
        assert!(ShareState::default().connect(&offer).is_err(), "nobody waits after Cancel");

        let receiver = Arc::new(ShareState::default());
        show(&receiver, Direction::Receive, Duration::ZERO);
        assert!(matches!(wait_until_done(&receiver), ShareStatus::Failed { .. }));
    }

    #[test]
    fn received_data_must_be_a_share() {
        let state = ShareState::default();
        assert!(state.keep_received(kind::SHARE, b"not a vault".to_vec()).is_err());
        assert!(state.keep_received(kind::VAULT, share_bytes()).is_err());
        assert!(state.keep_received(kind::SHARE, share_bytes()).is_ok());
        let mut large = share_bytes();
        large.resize(share::MAX_SHARE_BYTES + 1, 0);
        assert_eq!(state.keep_received(kind::SHARE, large), Err(TOO_LARGE.to_string()));
    }
}
