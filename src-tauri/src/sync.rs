//! Local Wi-Fi sync, app side: pairing, "Sync now" and moving the vault file between paired
//! devices. The laptop (Windows) listens; phones connect (see `dlock_core::sync_link` for the
//! encryption).
//!
//! Sync now: the phone sends its vault file; the laptop opens it with its own master password,
//! merges it (`dlock_core::merge`, saved with backups) and sends its merged file back, which the
//! phone merges too. If the laptop can't (different master password, or vaults made separately),
//! it answers "needs join": the phone fetches the laptop's vault, shows the join preview, and on
//! "Combine" joins its entries into it, keeps its old file as `vault.before-sync.kdbx` and uses the
//! laptop's vault and master password from then on.
//!
//! The laptop listens on [`PORT`] only while its vault is unlocked, while it shows a pairing QR or
//! waits to be confirmed, and, without a vault, once it has a paired phone (to receive the vault
//! after losing the old laptop). Only the encrypted vault file and device names travel.
//!
//! Files in the app data folder: `sync-key.bin` (this device's key pair) and `sync-devices.json`
//! (paired devices: the laptop keeps its phones, a phone keeps its one laptop).

use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use dlock_core::join::{self, JoinPreview};
use dlock_core::merge::{self, MergeSummary};
use dlock_core::pairing::{self, PairingOffer, QrMatrix};
use dlock_core::sync_link::{self, kind, Accepted, DeviceKey, Link, LinkError, PairingSecret, Peer, PublicKey};
use dlock_core::vault::{self, looks_like_kdbx, VaultError};
use dlock_core::{Database, ExposeSecret, SecretString};
use serde::Serialize;
use tauri::{AppHandle, Manager, State};

use crate::shared::SharedSession;

/// The laptop's sync port (TCP). Windows Firewall asks once whether DLOCK may use it.
pub const PORT: u16 = 47819;
const KEY_FILE: &str = "sync-key.bin";
const DEVICES_FILE: &str = "sync-devices.json";
/// How long a pairing QR (its one-time code) stays valid.
const OFFER_VALID: Duration = Duration::from_secs(5 * 60);
/// Event the laptop's UI gets after a phone synced (with a [`SyncNotice`]).
#[cfg(windows)]
const SYNCED_EVENT: &str = "vault-synced";

pub struct SyncState {
    dir: PathBuf,
    vault: PathBuf,
    key: Mutex<Option<Arc<DeviceKey>>>,
    /// Laptop: the one-time code of the QR being shown.
    offer: Mutex<Option<Offer>>,
    /// Either side: a pairing waiting to be confirmed on this device.
    pending: Mutex<Option<Pending>>,
    /// Laptop: why it can't listen, shown in Settings → Devices.
    problem: Mutex<Option<String>>,
    /// Phone: the laptop's vault between the join preview and "Combine".
    join: Mutex<Option<PendingJoin>>,
}

/// The laptop's vault (decrypted) and master password while the phone shows the join preview. No
/// `Debug`: it holds the vault. Dropped on Combine, Cancel and lock.
struct PendingJoin {
    laptop: Database,
    password: SecretString,
}

/// What the laptop's UI shows after a phone synced.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncNotice {
    device: String,
    summary: MergeSummary,
}

/// What "Sync now" did on the phone.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum SyncOutcome {
    /// Merged both ways; what changed on this phone.
    Synced { summary: MergeSummary },
    /// The vaults must be joined first (first sync).
    NeedsJoin,
}

/// The start of the first sync on the phone.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum JoinStart {
    /// The laptop's vault doesn't open with this phone's master password; ask for the laptop's
    /// (`wrong`: the one typed didn't open it either).
    NeedsPassword { wrong: bool },
    Preview { preview: JoinPreview },
}

// Only the Windows listener reads it, but it's built and tested on every platform.
#[cfg_attr(not(windows), allow(dead_code))]
struct Offer {
    secret: PairingSecret,
    expires: Instant,
}

struct Pending {
    peer: PublicKey,
    name: String,
    code: String,
    /// Phone: the laptop's address (a pending laptop-side pairing has none).
    address: Option<String>,
}

/// A pairing waiting to be confirmed: the other device's name and the 6-digit code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingRequest {
    name: String,
    code: String,
}

/// The pairing QR the laptop shows.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingQr {
    qr: QrMatrix,
    /// Seconds until the QR stops working.
    valid_for: u64,
}

/// A paired device as the UI lists it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    /// Its public key as hex (not secret), to remove it.
    id: String,
    name: String,
    address: Option<String>,
    last_sync: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicesStatus {
    devices: Vec<Device>,
    problem: Option<String>,
}

// The laptop methods are only called by the Windows listener, but are built and tested everywhere.
#[cfg_attr(not(windows), allow(dead_code))]
impl SyncState {
    pub fn new(dir: &Path, vault: PathBuf) -> Self {
        Self {
            dir: dir.to_path_buf(),
            vault,
            key: Mutex::new(None),
            offer: Mutex::new(None),
            pending: Mutex::new(None),
            problem: Mutex::new(None),
            join: Mutex::new(None),
        }
    }

    /// This device's key pair, made on first use.
    fn key(&self) -> Result<Arc<DeviceKey>, String> {
        let mut key = lock(&self.key)?;
        if key.is_none() {
            *key = Some(Arc::new(DeviceKey::load_or_create(&self.dir.join(KEY_FILE)).map_err(|err| err.to_string())?));
        }
        key.clone().ok_or_else(|| "internal error: no sync key".to_string())
    }

    fn peers(&self) -> Result<Vec<Peer>, String> {
        sync_link::load_peers(&self.dir.join(DEVICES_FILE)).map_err(|err| err.to_string())
    }

    fn save_peers(&self, peers: &[Peer]) -> Result<(), String> {
        sync_link::save_peers(&self.dir.join(DEVICES_FILE), peers).map_err(|err| err.to_string())
    }

    fn devices(&self) -> Result<Vec<Device>, String> {
        Ok(self
            .peers()?
            .into_iter()
            .map(|peer| Device {
                id: hex(&peer.public_key),
                name: peer.name,
                address: peer.address,
                last_sync: peer.last_sync,
            })
            .collect())
    }

    /// Records a finished sync with `key`'s device and returns its name.
    fn note_sync(&self, key: &PublicKey) -> Result<String, String> {
        let mut peers = self.peers()?;
        let peer = peers.iter_mut().find(|peer| peer.public_key == *key).ok_or("The device is no longer paired.")?;
        peer.last_sync = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|time| time.as_secs());
        let name = peer.name.clone();
        self.save_peers(&peers)?;
        Ok(name)
    }

    /// Forgets everything secret held between steps: the pairing QR and a waiting pairing, and the
    /// phone's join preview (on lock).
    pub fn forget_pending(&self) -> Result<(), String> {
        self.stop_pairing()?;
        *lock(&self.join)? = None;
        Ok(())
    }

    // --- Laptop ---

    /// Starts showing a pairing QR: a new one-time code, valid for [`OFFER_VALID`]. Any pairing
    /// waiting to be confirmed is dropped.
    fn start_offer(&self, address: String, name: String) -> Result<PairingOffer, String> {
        let secret = pairing::new_secret().map_err(|err| err.to_string())?;
        let offer = PairingOffer { key: *self.key()?.public(), secret, address, name };
        *lock(&self.offer)? = Some(Offer { secret, expires: Instant::now() + OFFER_VALID });
        *lock(&self.pending)? = None;
        Ok(offer)
    }

    /// The one-time code of the QR being shown, if it hasn't expired.
    fn active_secret(&self) -> Result<Option<PairingSecret>, String> {
        let mut offer = lock(&self.offer)?;
        if offer.as_ref().is_some_and(|offer| offer.expires <= Instant::now()) {
            *offer = None;
        }
        Ok(offer.as_ref().map(|offer| offer.secret))
    }

    /// Stops pairing on this device: the QR stops working and a waiting pairing is dropped.
    fn stop_pairing(&self) -> Result<(), String> {
        *lock(&self.offer)? = None;
        *lock(&self.pending)? = None;
        Ok(())
    }

    /// Laptop: a phone that connected with the QR and waits to be confirmed here.
    fn pairing_request(&self) -> Result<Option<PairingRequest>, String> {
        Ok(lock(&self.pending)?
            .as_ref()
            .filter(|pending| pending.address.is_none())
            .map(|pending| PairingRequest { name: pending.name.clone(), code: pending.code.clone() }))
    }

    /// Whether the laptop should be listening now.
    fn should_listen(&self, unlocked: bool) -> Result<bool, String> {
        if unlocked || self.active_secret()?.is_some() || lock(&self.pending)?.is_some() {
            return Ok(true);
        }
        Ok(!self.vault.try_exists().map_err(|err| err.to_string())? && !self.peers()?.is_empty())
    }

    /// Removes a paired phone: it can't connect any more.
    fn remove_device(&self, id: &str) -> Result<(), String> {
        let mut peers = self.peers()?;
        peers.retain(|peer| hex(&peer.public_key) != id);
        self.save_peers(&peers)
    }

    /// Answers one phone connection (pairing, or a request from a paired phone). Returns what to
    /// tell the laptop's user after a sync.
    fn serve(&self, stream: TcpStream, laptop_name: &str, shared: &SharedSession) -> Result<Option<SyncNotice>, String> {
        let key = self.key()?;
        let peers = self.peers()?;
        let secret = self.active_secret()?;
        let accepted = Link::accept(stream, &key, secret.as_ref(), |phone| {
            peers.iter().any(|peer| peer.public_key == *phone)
        })
        .map_err(|err| err.to_string())?;
        match accepted {
            Accepted::Pair { mut link, peer, code } => {
                // The QR's code works once; a new QR is needed for the next phone.
                *lock(&self.offer)? = None;
                let name = receive_name(&mut link)?;
                // Recorded before answering, so the laptop screen is ready when the phone shows its code.
                *lock(&self.pending)? = Some(Pending { peer, name, code, address: None });
                link.send(kind::HELLO, laptop_name.as_bytes()).map_err(|err| err.to_string())?;
                Ok(None)
            }
            Accepted::Sync { mut link, peer } => {
                let (request, payload) = link.recv().map_err(|err| err.to_string())?;
                let (answer, message, notice) = match self.answer(shared, &peer, request, &payload) {
                    Ok(answer) => answer,
                    Err(refusal) => (kind::REFUSED, refusal.into_bytes(), None),
                };
                link.send(answer, &message).map_err(|err| err.to_string())?;
                Ok(notice)
            }
        }
    }

    /// What the laptop sends back for a paired phone's request, or why it refuses.
    fn answer(
        &self,
        shared: &SharedSession,
        phone: &PublicKey,
        request: u8,
        payload: &[u8],
    ) -> Result<(u8, Vec<u8>, Option<SyncNotice>), String> {
        let has_vault = self.vault.try_exists().map_err(|err| err.to_string())?;
        if request == kind::SYNC {
            if !has_vault {
                return Err("This laptop has no vault yet: send this phone's vault to it instead.".into());
            }
            return match self.merge_from_phone(shared, payload)? {
                Some((summary, merged)) => {
                    let device = self.note_sync(phone)?;
                    Ok((kind::VAULT, merged, Some(SyncNotice { device, summary })))
                }
                None => Ok((kind::NEEDS_JOIN, Vec::new(), None)),
            };
        }
        let result: Result<(u8, Vec<u8>), String> = match request {
            kind::GET_VAULT if has_vault => Ok((kind::VAULT, fs::read(&self.vault).map_err(|err| err.to_string())?)),
            kind::GET_VAULT => Err("This laptop has no vault yet.".into()),
            kind::PUT_VAULT if has_vault => {
                Err("This laptop already has a vault, so it wasn't replaced. Use Sync instead.".into())
            }
            kind::PUT_VAULT => {
                store_new_vault(&self.vault, payload)?;
                Ok((kind::DONE, Vec::new()))
            }
            _ => Err("The laptop doesn't understand this request; update DLOCK on both devices.".into()),
        };
        let (answer, message) = result?;
        Ok((answer, message, None))
    }

    /// Laptop: merges the phone's vault file into the unlocked vault (saved with backups) and
    /// returns what changed and the merged file; `None` if they must be joined first.
    fn merge_from_phone(&self, shared: &SharedSession, file: &[u8]) -> Result<Option<(MergeSummary, Vec<u8>)>, String> {
        let mut session = shared.session()?;
        let locked = |_| "DLOCK is locked on the laptop; unlock it, then sync again.".to_string();
        let phone = match vault::open(&mut &file[..], session.master_password().map_err(locked)?.expose_secret()) {
            Ok(db) => db,
            Err(VaultError::WrongPassword) => return Ok(None),
            Err(err) => return Err(err.to_string()),
        };
        if phone.root().id() != session.vault().map_err(locked)?.root().id() {
            return Ok(None);
        }
        let summary = session.edit(|db| Ok(merge::merge(db, &phone)?)).map_err(|err| err.to_string())?;
        let merged = fs::read(session.path()).map_err(|err| err.to_string())?;
        Ok(Some((summary, merged)))
    }

    // --- Phone ---

    /// Connects with a scanned pairing QR and exchanges names. The pairing then waits for "Codes
    /// match" on this phone ([`Self::confirm`]).
    fn pair_with(&self, qr_text: &str, my_name: &str) -> Result<PairingRequest, String> {
        let offer = PairingOffer::from_qr_text(qr_text).map_err(|err| err.to_string())?;
        let address = parse_address(&offer.address)?;
        let (mut link, code) =
            Link::pair_connect(address, &*self.key()?, &offer.key, &offer.secret).map_err(|err| phone_error(err, &offer.address))?;
        link.send(kind::HELLO, pairing::clean_name(my_name).as_bytes()).map_err(|err| phone_error(err, &offer.address))?;
        let name = receive_name(&mut link)?;
        let request = PairingRequest { name: name.clone(), code: code.clone() };
        *lock(&self.pending)? = Some(Pending { peer: offer.key, name, code, address: Some(offer.address) });
        Ok(request)
    }

    /// "Pair" (laptop) / "Done" (phone) (`accept`) or "Cancel" for the waiting pairing. The laptop
    /// adds the phone to its devices, only with `typed_code` = the code on the phone's screen: a
    /// device that scanned the QR before your phone never shows its code there. A wrong code keeps
    /// the pairing waiting. A phone keeps only this laptop.
    fn confirm(&self, accept: bool, typed_code: Option<&str>) -> Result<(), String> {
        let pending = {
            let mut waiting = lock(&self.pending)?;
            let Some(pending) = waiting.take() else {
                return Err("No device is waiting to be paired; start again.".into());
            };
            let typed = typed_code.map(|code| code.replace(' ', ""));
            if accept && pending.address.is_none() && typed.as_deref() != Some(pending.code.as_str()) {
                *waiting = Some(pending);
                return Err("That isn't the code on the phone. Check it and type it again.".into());
            }
            pending
        };
        if !accept {
            return Ok(());
        }
        let peer = Peer { name: pending.name, public_key: pending.peer, address: pending.address, last_sync: None };
        let mut peers = if peer.address.is_some() { Vec::new() } else { self.peers()? };
        peers.retain(|known| known.public_key != peer.public_key);
        peers.push(peer);
        self.save_peers(&peers)
    }

    /// The phone's paired laptop: its key and address.
    fn laptop(&self) -> Result<(PublicKey, String), String> {
        let peer = self.peers()?.into_iter().next().ok_or("This phone isn't paired with a laptop yet.")?;
        let address = peer.address.ok_or("The laptop's address is missing; pair again.")?;
        Ok((peer.public_key, address))
    }

    /// Sends one request to the paired laptop and returns its answer (a refusal becomes an error).
    fn ask_laptop(&self, request: u8, payload: &[u8]) -> Result<(u8, Vec<u8>), String> {
        let (laptop, address) = self.laptop()?;
        let mut link = Link::connect(parse_address(&address)?, &*self.key()?, &laptop).map_err(|err| phone_error(err, &address))?;
        link.send(request, payload).map_err(|err| phone_error(err, &address))?;
        match link.recv().map_err(|err| phone_error(err, &address))? {
            (kind::REFUSED, message) => Err(String::from_utf8_lossy(&message).into_owned()),
            answer => Ok(answer),
        }
    }

    /// A new phone: fetches the laptop's vault file and stores it as this phone's vault.
    fn get_vault(&self) -> Result<(), String> {
        if self.vault.try_exists().map_err(|err| err.to_string())? {
            return Err("This phone already has a vault, so it wasn't replaced.".into());
        }
        match self.ask_laptop(kind::GET_VAULT, &[])? {
            (kind::VAULT, bytes) => store_new_vault(&self.vault, &bytes),
            _ => Err("The laptop sent something unexpected; update DLOCK on both devices.".into()),
        }
    }

    /// "Sync now": sends this phone's vault to the laptop and merges the laptop's merged vault
    /// back in (saved with backups).
    fn sync_now(&self, shared: &SharedSession) -> Result<SyncOutcome, String> {
        if !shared.is_unlocked()? {
            return Err(VaultError::Locked.to_string());
        }
        let (laptop_key, _) = self.laptop()?;
        let file = fs::read(&self.vault).map_err(|err| err.to_string())?;
        match self.ask_laptop(kind::SYNC, &file)? {
            (kind::NEEDS_JOIN, _) => Ok(SyncOutcome::NeedsJoin),
            (kind::VAULT, merged) => {
                let mut session = shared.session()?;
                let password = session.master_password().map_err(|err| err.to_string())?;
                let laptop = vault::open(&mut &merged[..], password.expose_secret()).map_err(|err| err.to_string())?;
                let summary = session.edit(|db| Ok(merge::merge(db, &laptop)?)).map_err(|err| err.to_string())?;
                drop(session);
                self.note_sync(&laptop_key)?;
                Ok(SyncOutcome::Synced { summary })
            }
            _ => Err("The laptop sent something unexpected; update DLOCK on both devices.".into()),
        }
    }

    /// First sync: fetches the laptop's vault, opens it with `laptop_password` (or this phone's
    /// master password) and returns the join preview.
    fn prepare_join(&self, shared: &SharedSession, laptop_password: Option<String>) -> Result<JoinStart, String> {
        let typed = laptop_password.is_some();
        let file = match self.ask_laptop(kind::GET_VAULT, &[])? {
            (kind::VAULT, file) => file,
            _ => return Err("The laptop sent something unexpected; update DLOCK on both devices.".into()),
        };
        let password = match laptop_password {
            Some(password) => SecretString::from(password),
            None => SecretString::from(
                shared.session()?.master_password().map_err(|err| err.to_string())?.expose_secret().to_owned(),
            ),
        };
        let laptop = match vault::open(&mut &file[..], password.expose_secret()) {
            Ok(db) => db,
            Err(VaultError::WrongPassword | VaultError::EmptyPassword) => return Ok(JoinStart::NeedsPassword { wrong: typed }),
            Err(err) => return Err(err.to_string()),
        };
        let preview = join::preview(&laptop, shared.session()?.vault().map_err(|err| err.to_string())?)
            .map_err(|err| err.to_string())?;
        *lock(&self.join)? = Some(PendingJoin { laptop, password });
        Ok(JoinStart::Preview { preview })
    }

    /// "Combine": joins this phone's entries into the laptop's vault, keeps the old file, and uses
    /// the joined vault (with the laptop's master password) from now on.
    fn apply_join(&self, shared: &SharedSession) -> Result<JoinPreview, String> {
        let PendingJoin { mut laptop, password } =
            lock(&self.join)?.take().ok_or("The first sync was interrupted; start it again.")?;
        let mut session = shared.session()?;
        let done = join::apply(&mut laptop, session.vault().map_err(|err| err.to_string())?)
            .map_err(|err| err.to_string())?;
        keep_before_sync(&self.vault)?;
        session.replace(laptop, password).map_err(|err| err.to_string())?;
        Ok(done)
    }

    /// Phone: forgets the paired laptop.
    fn forget_laptop(&self) -> Result<(), String> {
        self.save_peers(&[])
    }

    /// After losing the laptop: sends this phone's vault file to a new laptop that has none.
    fn send_vault(&self) -> Result<(), String> {
        let bytes = fs::read(&self.vault).map_err(|err| err.to_string())?;
        match self.ask_laptop(kind::PUT_VAULT, &bytes)? {
            (kind::DONE, _) => Ok(()),
            _ => Err("The laptop sent something unexpected; update DLOCK on both devices.".into()),
        }
    }
}

/// Reads the other device's name (pairing).
fn receive_name(link: &mut Link) -> Result<String, String> {
    match link.recv().map_err(|err| err.to_string())? {
        (kind::HELLO, name) => {
            let name = pairing::clean_name(&String::from_utf8_lossy(&name));
            Ok(if name.is_empty() { "Unnamed device".into() } else { name })
        }
        _ => Err("The other device sent something unexpected; update DLOCK on both devices.".into()),
    }
}

/// Copies the vault file to `vault.before-sync.kdbx` (or `-2`, `-3`… if that exists) before the
/// first sync replaces it, so an earlier copy is never overwritten.
fn keep_before_sync(vault: &Path) -> Result<PathBuf, String> {
    let copy = (1..)
        .map(|n| match n {
            1 => vault.with_file_name("vault.before-sync.kdbx"),
            n => vault.with_file_name(format!("vault.before-sync-{n}.kdbx")),
        })
        .find(|path| !path.exists())
        .ok_or("internal error: no free backup name")?;
    fs::copy(vault, &copy).map_err(|err| err.to_string())?;
    Ok(copy)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Stores a received vault file as this device's vault, only if it has none and the file looks
/// like a KeePass vault. Written to a temporary file first, then renamed into place.
fn store_new_vault(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if !looks_like_kdbx(bytes) {
        return Err("The received file isn't a KeePass vault; nothing was saved.".into());
    }
    if path.try_exists().map_err(|err| err.to_string())? {
        return Err("This device already has a vault, so it wasn't replaced.".into());
    }
    let temp = path.with_extension("kdbx.received");
    fs::write(&temp, bytes).map_err(|err| err.to_string())?;
    fs::rename(&temp, path).map_err(|err| err.to_string())
}

fn parse_address(address: &str) -> Result<SocketAddr, String> {
    address.parse().map_err(|_| "The laptop's address in the pairing QR code is damaged.".to_string())
}

/// A phone-side connection problem in words that say what to check.
fn phone_error(err: LinkError, address: &str) -> String {
    match err {
        LinkError::Io(err)
            if matches!(
                err.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ) =>
        {
            "The laptop hung up: it doesn't know this phone. Type this phone's code on the laptop, or pair again.".into()
        }
        LinkError::Io(_) => format!(
            "Can't reach the laptop at {address}. Check that DLOCK is open there, both devices are on the same Wi-Fi, \
             and Windows Firewall allows DLOCK on private networks. If the laptop's address changed, pair again."
        ),
        LinkError::Noise(_) => "The laptop's key doesn't match this pairing; pair again.".into(),
        other => other.to_string(),
    }
}

/// The laptop's name for the QR (Windows' computer name).
pub(crate) fn laptop_name() -> String {
    pairing::clean_name(&std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Laptop".into()))
}

/// The laptop's address on the local network for the pairing QR (sync port).
fn local_address() -> Result<String, String> {
    Ok(SocketAddr::new(local_ip()?, PORT).to_string())
}

/// This device's address on the local network: the one the OS would use to reach other devices.
/// Connecting a UDP socket only picks the route; nothing is sent (192.0.2.1 is a reserved
/// documentation address, never contacted).
pub(crate) fn local_ip() -> Result<IpAddr, String> {
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|err| err.to_string())?;
    socket.connect("192.0.2.1:9").map_err(|_| no_network())?;
    let ip = socket.local_addr().map_err(|err| err.to_string())?.ip();
    if ip.is_loopback() || ip.is_unspecified() {
        return Err(no_network());
    }
    Ok(ip)
}

fn no_network() -> String {
    "This device isn't connected to a network. Connect it to the same Wi-Fi as the other device.".into()
}

fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, String> {
    mutex.lock().map_err(|_| "internal error: sync state is unavailable".to_string())
}

/// Windows: listens for phones in the background while [`SyncState::should_listen`] says so, one
/// connection at a time. If the port can't be opened, the reason is shown in Settings → Devices.
#[cfg(windows)]
pub fn start(app: AppHandle) {
    use std::net::TcpListener;
    use std::thread;

    const CHECK_EVERY: Duration = Duration::from_millis(250);

    let _ = thread::Builder::new().name("dlock-sync".into()).spawn(move || {
        let state = app.state::<SyncState>();
        let mut listener: Option<TcpListener> = None;
        loop {
            let unlocked = crate::shared::SESSION.is_unlocked().unwrap_or(false);
            if !state.should_listen(unlocked).unwrap_or(false) {
                listener = None;
                thread::sleep(CHECK_EVERY);
                continue;
            }
            if listener.is_none() {
                match TcpListener::bind(("0.0.0.0", PORT)).and_then(|socket| socket.set_nonblocking(true).map(|()| socket)) {
                    Ok(socket) => {
                        listener = Some(socket);
                        if let Ok(mut problem) = state.problem.lock() {
                            *problem = None;
                        }
                    }
                    Err(err) => {
                        if let Ok(mut problem) = state.problem.lock() {
                            *problem = Some(format!("Phones can't connect: port {PORT} is unavailable ({err})."));
                        }
                        thread::sleep(Duration::from_secs(5));
                        continue;
                    }
                }
            }
            match listener.as_ref().map(TcpListener::accept) {
                Some(Ok((stream, _))) => {
                    // A failed connection only affects that phone, which shows its own error.
                    if stream.set_nonblocking(false).is_ok()
                        && let Ok(Some(notice)) = state.serve(stream, &laptop_name(), &crate::shared::SESSION)
                    {
                        use tauri::Emitter;
                        // The UI also refreshes when it becomes visible, so a missed event is harmless.
                        let _ = app.emit(SYNCED_EVENT, notice);
                    }
                }
                _ => thread::sleep(CHECK_EVERY),
            }
        }
    });
}

async fn blocking<T: Send + 'static>(
    app: AppHandle,
    work: impl FnOnce(&SyncState) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(move || work(&app.state::<SyncState>()))
        .await
        .map_err(|_| "internal error: the task stopped unexpectedly".to_string())?
}

// --- Commands: laptop (Windows) ---

/// Starts showing the pairing QR (Settings → Devices → Add a device, or "Receive my vault").
#[tauri::command]
pub async fn start_pairing(app: AppHandle) -> Result<PairingQr, String> {
    blocking(app, |state| {
        let offer = state.start_offer(local_address()?, laptop_name())?;
        let qr = pairing::qr_matrix(&offer.to_qr_text()).map_err(|err| err.to_string())?;
        Ok(PairingQr { qr, valid_for: OFFER_VALID.as_secs() })
    })
    .await
}

#[tauri::command]
pub async fn pairing_request(state: State<'_, SyncState>) -> Result<Option<PairingRequest>, String> {
    state.pairing_request()
}

#[tauri::command]
pub async fn stop_pairing(state: State<'_, SyncState>) -> Result<(), String> {
    state.stop_pairing()
}

/// Removes a paired phone (revokes its key).
#[tauri::command]
pub async fn remove_device(state: State<'_, SyncState>, id: String) -> Result<(), String> {
    state.remove_device(&id)
}

#[tauri::command]
pub async fn list_devices(state: State<'_, SyncState>) -> Result<DevicesStatus, String> {
    Ok(DevicesStatus { devices: state.devices()?, problem: lock(&state.problem)?.clone() })
}

// --- Commands: either side ---

/// "Pair" (laptop) / "Done" (phone) (`accept`) or "Cancel" for the pairing waiting on this
/// device; the laptop also needs the `code` typed from the phone's screen.
#[tauri::command]
pub async fn confirm_pairing(app: AppHandle, accept: bool, code: Option<String>) -> Result<(), String> {
    blocking(app, move |state| state.confirm(accept, code.as_deref())).await
}

// --- Commands: phone (Android) ---

#[tauri::command]
pub async fn pair_with_laptop(app: AppHandle, qr: String, name: String) -> Result<PairingRequest, String> {
    blocking(app, move |state| state.pair_with(&qr, &name)).await
}

/// The phone's paired laptop, if any.
#[tauri::command]
pub async fn paired_laptop(state: State<'_, SyncState>) -> Result<Option<Device>, String> {
    Ok(state.devices()?.into_iter().next())
}

#[tauri::command]
pub async fn sync_now(app: AppHandle) -> Result<SyncOutcome, String> {
    blocking(app, |state| state.sync_now(&crate::shared::SESSION)).await
}

#[tauri::command]
pub async fn prepare_join(app: AppHandle, laptop_password: Option<String>) -> Result<JoinStart, String> {
    blocking(app, move |state| state.prepare_join(&crate::shared::SESSION, laptop_password)).await
}

#[tauri::command]
pub async fn apply_join(app: AppHandle) -> Result<JoinPreview, String> {
    blocking(app, |state| state.apply_join(&crate::shared::SESSION)).await
}

#[tauri::command]
pub async fn cancel_join(state: State<'_, SyncState>) -> Result<(), String> {
    *lock(&state.join)? = None;
    Ok(())
}

#[tauri::command]
pub async fn forget_laptop(state: State<'_, SyncState>) -> Result<(), String> {
    state.forget_laptop()
}

#[tauri::command]
pub async fn get_vault_from_laptop(app: AppHandle) -> Result<(), String> {
    blocking(app, SyncState::get_vault).await
}

#[tauri::command]
pub async fn send_vault_to_laptop(app: AppHandle) -> Result<(), String> {
    blocking(app, SyncState::send_vault).await
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use dlock_core::entries::{self, EntryInput, OtpChange};
    use dlock_core::join::JoinStatus;
    use dlock_core::session::Session;
    use dlock_core::vault::KdfParams;

    use super::*;

    const FAKE_VAULT: &[u8] = &[0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 1, 2, 3];

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join("dlock-app-tests").join(name);
        if dir.exists() {
            fs::remove_dir_all(&dir).expect("clear test folder");
        }
        fs::create_dir_all(&dir).expect("create test folder");
        dir
    }

    /// A device's sync state and vault session, both in a fresh test folder.
    fn device(name: &str) -> (SyncState, &'static SharedSession) {
        let dir = test_dir(name);
        let shared: &'static SharedSession = Box::leak(Box::new(SharedSession::new()));
        shared.init(&dir).expect("init session");
        (SyncState::new(&dir, dir.join(crate::shared::VAULT_FILE_NAME)), shared)
    }

    /// Creates the device's vault (unlocked) with one entry per title.
    fn create_vault(shared: &SharedSession, password: &str, titles: &[&str]) {
        let mut session = shared.session().expect("session");
        let path = session.path().to_path_buf();
        let kdf = KdfParams { iterations: 1, memory_bytes: 1024 * 1024, parallelism: 1 };
        *session = Session::create(path, SecretString::from(password.to_string()), &kdf).expect("create vault");
        for title in titles {
            session.edit(|db| entries::create_entry(db, &entry(title))).expect("add entry");
        }
    }

    fn entry(title: &str) -> EntryInput {
        EntryInput {
            title: title.to_string(),
            username: "test@example.com".to_string(),
            password: Some("Test123!".to_string()),
            url: format!("https://{}.example.com", title.to_lowercase().replace(' ', "-")),
            notes: String::new(),
            tags: Vec::new(),
            otp: OtpChange::Keep,
        }
    }

    fn titles(shared: &SharedSession) -> Vec<String> {
        let session = shared.session().expect("session");
        let mut titles: Vec<String> =
            entries::list_entries(session.vault().expect("unlocked")).into_iter().map(|entry| entry.title).collect();
        titles.sort();
        titles
    }

    /// A laptop answering every connection on a loopback port; returns its address.
    fn serve_forever(laptop: Arc<SyncState>, shared: &'static SharedSession) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = laptop.serve(stream, "Test laptop", shared);
            }
        });
        address
    }

    /// Pairs the phone with the laptop: "Done" on the phone, its code typed on the laptop.
    fn pair(laptop: &SyncState, phone: &SyncState, address: String) {
        let qr = laptop.start_offer(address, "Test laptop".into()).expect("offer").to_qr_text();
        let request = phone.pair_with(&qr, "Test phone").expect("pair");
        phone.confirm(true, None).expect("phone confirms");
        laptop.confirm(true, Some(&request.code)).expect("laptop confirms");
    }

    #[test]
    fn a_new_phone_pairs_and_gets_the_vault_and_a_new_laptop_receives_it() {
        let (laptop, laptop_session) = device("sync-laptop");
        let laptop = Arc::new(laptop);
        let (phone, _) = device("sync-phone");
        let address = serve_forever(laptop.clone(), laptop_session);
        fs::write(&laptop.vault, FAKE_VAULT).expect("laptop vault");

        let qr = laptop.start_offer(address, "Test laptop".into()).expect("offer").to_qr_text();
        let request = phone.pair_with(&qr, "Test phone").expect("pair");
        assert_eq!(request.name, "Test laptop");
        let waiting = laptop.pairing_request().expect("status").expect("waiting");
        assert_eq!((waiting.name.as_str(), &waiting.code), ("Test phone", &request.code));
        assert!(phone.pair_with(&qr, "Other phone").is_err(), "the QR works once");

        phone.confirm(true, None).expect("phone confirms");
        assert!(phone.get_vault().is_err(), "the laptop hasn't confirmed yet");
        assert!(laptop.confirm(true, None).is_err(), "the laptop needs the phone's code");
        let wrong = if request.code == "000000" { "111111" } else { "000000" };
        assert!(laptop.confirm(true, Some(wrong)).is_err(), "a wrong code doesn't pair");
        assert!(laptop.devices().expect("devices").is_empty());
        let spaced = format!("{} {}", &request.code[..3], &request.code[3..]);
        laptop.confirm(true, Some(&spaced)).expect("the right code (as shown, with a space) pairs");
        assert_eq!(laptop.devices().expect("devices")[0].name, "Test phone");

        phone.get_vault().expect("get vault");
        assert_eq!(fs::read(&phone.vault).expect("phone vault"), FAKE_VAULT);
        assert!(phone.get_vault().is_err(), "an existing vault isn't replaced");

        let refused = phone.send_vault().expect_err("laptop has a vault");
        assert!(refused.contains("already has a vault"));
        fs::remove_file(&laptop.vault).expect("laptop lost");
        phone.send_vault().expect("send vault");
        assert_eq!(fs::read(&laptop.vault).expect("new laptop vault"), FAKE_VAULT);
    }

    #[test]
    fn cancelled_or_expired_pairing_stores_nothing() {
        let (laptop, laptop_session) = device("sync-cancel-laptop");
        let laptop = Arc::new(laptop);
        let (phone, _) = device("sync-cancel-phone");
        let address = serve_forever(laptop.clone(), laptop_session);

        let qr = laptop.start_offer(address.clone(), "Test laptop".into()).expect("offer").to_qr_text();
        phone.pair_with(&qr, "Test phone").expect("pair");
        laptop.confirm(false, None).expect("cancel");
        assert!(laptop.devices().expect("devices").is_empty());

        let qr = laptop.start_offer(address, "Test laptop".into()).expect("offer").to_qr_text();
        lock(&laptop.offer).expect("offer").as_mut().expect("offer").expires = Instant::now();
        assert!(phone.pair_with(&qr, "Test phone").is_err(), "expired QR");
    }

    #[test]
    fn received_files_must_look_like_a_vault() {
        let dir = test_dir("sync-store");
        let path = dir.join("vault.kdbx");
        assert!(store_new_vault(&path, b"not a vault").is_err());
        assert!(!path.exists());
        store_new_vault(&path, FAKE_VAULT).expect("store");
        assert!(store_new_vault(&path, FAKE_VAULT).is_err(), "never replaced");
    }

    #[test]
    fn the_laptop_listens_only_when_needed() {
        let (laptop, _) = device("sync-listen");
        assert!(!laptop.should_listen(false).unwrap(), "fresh install: no firewall prompt");
        assert!(laptop.should_listen(true).unwrap(), "unlocked");
        laptop.start_offer("127.0.0.1:1".into(), "Test laptop".into()).unwrap();
        assert!(laptop.should_listen(false).unwrap(), "showing a QR");
        laptop.stop_pairing().unwrap();
        laptop
            .save_peers(&[Peer { name: "Test phone".into(), public_key: [1; 32], address: None, last_sync: None }])
            .unwrap();
        assert!(laptop.should_listen(false).unwrap(), "no vault but a paired phone: waiting to receive it");
        fs::write(&laptop.vault, FAKE_VAULT).unwrap();
        assert!(!laptop.should_listen(false).unwrap(), "locked vault");
    }

    #[test]
    fn first_sync_joins_then_sync_now_merges_both_ways() {
        let (laptop, laptop_session) = device("sync-merge-laptop");
        let laptop = Arc::new(laptop);
        let (phone, phone_session) = device("sync-merge-phone");
        create_vault(laptop_session, "Test123!", &["Laptop entry"]);
        create_vault(phone_session, "Phone123!", &["Phone entry"]);
        let address = serve_forever(laptop.clone(), laptop_session);
        pair(&laptop, &phone, address);

        // Separate vaults with different master passwords: join first.
        assert!(matches!(phone.sync_now(phone_session), Ok(SyncOutcome::NeedsJoin)));
        assert!(matches!(phone.prepare_join(phone_session, None), Ok(JoinStart::NeedsPassword { wrong: false })));
        assert!(matches!(
            phone.prepare_join(phone_session, Some("Wrong1!".into())),
            Ok(JoinStart::NeedsPassword { wrong: true })
        ));
        let Ok(JoinStart::Preview { preview }) = phone.prepare_join(phone_session, Some("Test123!".into())) else {
            panic!("expected a preview");
        };
        assert_eq!(preview.rows.len(), 1);
        assert_eq!((preview.rows[0].title.as_str(), preview.rows[0].status), ("Phone entry", JoinStatus::New));
        phone.apply_join(phone_session).expect("combine");
        assert_eq!(titles(phone_session), ["Laptop entry", "Phone entry"]);
        assert!(phone.vault.with_file_name("vault.before-sync.kdbx").exists(), "old phone vault kept");
        assert!(dlock_core::vault_file::open(&phone.vault, "Test123!").is_ok(), "laptop's password now");

        // Now copies of one vault: Sync now brings the phone's entry to the laptop.
        let Ok(SyncOutcome::Synced { summary }) = phone.sync_now(phone_session) else { panic!("expected a sync") };
        assert!(summary.is_empty(), "the phone already had everything");
        assert_eq!(titles(laptop_session), ["Laptop entry", "Phone entry"]);
        assert!(phone.devices().unwrap()[0].last_sync.is_some());
        assert!(laptop.devices().unwrap()[0].last_sync.is_some());

        // A change on the laptop reaches the phone.
        laptop_session.session().unwrap().edit(|db| entries::create_entry(db, &entry("New on laptop"))).unwrap();
        let Ok(SyncOutcome::Synced { summary }) = phone.sync_now(phone_session) else { panic!("expected a sync") };
        assert_eq!(summary.added, ["New on laptop"]);

        // A removed phone is turned away.
        let id = laptop.devices().unwrap()[0].id.clone();
        laptop.remove_device(&id).unwrap();
        let refused = phone.sync_now(phone_session).expect_err("removed");
        assert!(refused.contains("doesn't know this phone"));
    }

    #[test]
    fn a_locked_laptop_refuses_to_sync_and_cancel_drops_the_preview() {
        let (laptop, laptop_session) = device("sync-locked-laptop");
        let laptop = Arc::new(laptop);
        let (phone, phone_session) = device("sync-locked-phone");
        create_vault(laptop_session, "Test123!", &["Laptop entry"]);
        create_vault(phone_session, "Test123!", &["Phone entry"]);
        let address = serve_forever(laptop.clone(), laptop_session);
        pair(&laptop, &phone, address);

        // Same password but separate vaults: the preview opens without asking.
        assert!(matches!(phone.prepare_join(phone_session, None), Ok(JoinStart::Preview { .. })));
        phone.forget_pending().unwrap();
        assert!(phone.apply_join(phone_session).is_err(), "nothing to combine after cancel / lock");

        laptop_session.lock().unwrap();
        let refused = phone.sync_now(phone_session).expect_err("locked laptop");
        assert!(refused.contains("locked"));
        assert_eq!(titles(phone_session), ["Phone entry"]);
    }

    #[test]
    fn the_old_vault_copy_never_overwrites_an_earlier_one() {
        let dir = test_dir("sync-before");
        let vault = dir.join("vault.kdbx");
        fs::write(&vault, FAKE_VAULT).unwrap();
        assert_eq!(keep_before_sync(&vault).unwrap(), dir.join("vault.before-sync.kdbx"));
        assert_eq!(keep_before_sync(&vault).unwrap(), dir.join("vault.before-sync-2.kdbx"));
    }
}
