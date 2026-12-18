//! Sharing: chosen entries go into a separate, new KeePass vault locked with its own share
//! password, sent once over the local Wi-Fi (or saved as a file). The receiver opens it with that
//! password, previews it and adds the entries to its own vault ([`crate::join`]: add-only, nothing
//! existing changes, a second receive adds nothing).
//!
//! The device waiting for the connection shows a QR code: `dlock-share:` followed by JSON
//! `{"v":1,"d":"send"|"receive","s":"<one-time code, hex>","a":"<ip:port>","n":"<device name>"}`.
//! `d` says what the device showing it does; the device that scans it does the other half.

use keepass::Database;
use serde::{Deserialize, Serialize};

use crate::entries;
use crate::join;
use crate::pairing::{self, PairingError};
use crate::sync_link::PairingSecret;
use crate::vault::{self, KdfCost, KdfParams, VaultError};

/// Start of every share QR's text; the QR reader looks for it.
pub const QR_PREFIX: &str = "dlock-share:";
const VERSION: u8 = 1;

/// Largest share file accepted. Shares hold text only (no attachments): a few KiB per entry.
/// Also bounds how much a compressed share can grow when opened.
pub const MAX_SHARE_BYTES: usize = 1024 * 1024;

/// The most work a received share may ask for when it's opened (its key-derivation settings are
/// chosen by whoever made it). DLOCK's own shares use 256 MiB × 2 passes; KeePassXC's defaults
/// are smaller.
const MAX_ARGON2_MEMORY: u64 = 1024 * 1024 * 1024;
/// Memory × passes: 16 times DLOCK's own setting.
const MAX_ARGON2_WORK: u64 = 8 * 1024 * 1024 * 1024;
const MAX_ARGON2_PARALLELISM: u32 = 16;
const MAX_AES_ROUNDS: u64 = 100_000_000;

/// What the device showing the QR does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Direction {
    /// It sends a share: the scanning device receives it.
    Send,
    /// It waits to receive a share: the scanning device sends one.
    Receive,
}

/// What a share QR holds. The one-time code is valid for one connection within a few minutes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareOffer {
    pub direction: Direction,
    pub secret: PairingSecret,
    /// Where the scanning device connects, e.g. "192.168.1.20:51234".
    pub address: String,
    pub name: String,
}

#[derive(Serialize, Deserialize)]
struct QrJson {
    v: u8,
    d: Direction,
    s: String,
    a: String,
    n: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShareError {
    #[error("this isn't a DLOCK sharing QR code")]
    NotShare,
    #[error("this sharing QR code is from a newer DLOCK; update DLOCK on this device")]
    NewerVersion,
    #[error("the sharing QR code is damaged")]
    Damaged,
    #[error("choose at least one entry to share")]
    NothingChosen,
    #[error("this isn't a shared DLOCK / KeePass file")]
    NotAVault,
    #[error("this shared file is too large")]
    TooLarge,
    #[error("this shared file asks for too much work to open; ask for a new one from DLOCK")]
    TooSlow,
}

impl ShareOffer {
    pub fn to_qr_text(&self) -> String {
        let json = QrJson {
            v: VERSION,
            d: self.direction,
            s: pairing::hex(&self.secret),
            a: self.address.clone(),
            n: self.name.clone(),
        };
        // Serialising plain strings and numbers can't fail.
        format!("{QR_PREFIX}{}", serde_json::to_string(&json).unwrap_or_default())
    }

    pub fn from_qr_text(text: &str) -> Result<Self, ShareError> {
        let json = text.trim().strip_prefix(QR_PREFIX).ok_or(ShareError::NotShare)?;
        let value: serde_json::Value = serde_json::from_str(json).map_err(|_| ShareError::Damaged)?;
        if value.get("v").and_then(serde_json::Value::as_u64).is_some_and(|v| v > u64::from(VERSION)) {
            return Err(ShareError::NewerVersion);
        }
        let json: QrJson = serde_json::from_value(value).map_err(|_| ShareError::Damaged)?;
        Ok(Self {
            direction: json.d,
            secret: pairing::unhex(&json.s).ok_or(ShareError::Damaged)?,
            address: json.a,
            name: pairing::clean_name(&json.n),
        })
    }
}

/// A new one-time code for a share QR, from the operating system's secure random source.
pub fn new_secret() -> Result<PairingSecret, PairingError> {
    pairing::new_secret()
}

/// A new vault holding copies of the chosen entries (outside the Recycle Bin), saved with the share
/// password: every text field (2FA, Android app names and other extra fields included), tags and
/// times, in groups of the same names (a Wi-Fi network stays one). Copies get new IDs; history,
/// attachments and icons aren't shared. Returns the `.kdbx` file's bytes.
pub fn build_share(db: &Database, ids: &[String], password: &str, kdf: &KdfParams) -> Result<Vec<u8>, VaultError> {
    if ids.is_empty() {
        return Err(VaultError::Share(ShareError::NothingChosen));
    }
    let live: Vec<_> = entries::live_entries(db).collect();
    let mut share = vault::new_database(kdf);
    for id in ids {
        let entry = live.iter().find(|entry| entry.id().to_string() == *id).ok_or(VaultError::EntryNotFound)?;
        let group = join::group_for(&mut share, &join::group_path(db, entry))?;
        let mut group = share.group_mut(group).ok_or(VaultError::EntryNotFound)?;
        let mut copy = group.add_entry();
        copy.fields = entry.fields.clone();
        copy.tags = entry.tags.clone();
        copy.times = entry.times.clone();
    }
    let mut bytes = Vec::new();
    vault::save(&mut share, &mut bytes, password)?;
    if bytes.len() > MAX_SHARE_BYTES {
        return Err(VaultError::Share(ShareError::TooLarge));
    }
    Ok(bytes)
}

/// Opens a received share with its share password. Files over [`MAX_SHARE_BYTES`] or whose
/// key-derivation settings would take too long or too much memory are refused before opening.
pub fn open_share(bytes: &[u8], password: &str) -> Result<Database, VaultError> {
    if !vault::looks_like_kdbx(bytes) {
        return Err(VaultError::Share(ShareError::NotAVault));
    }
    if bytes.len() > MAX_SHARE_BYTES {
        return Err(VaultError::Share(ShareError::TooLarge));
    }
    if !affordable(vault::kdf_cost(bytes).ok_or(ShareError::NotAVault)?) {
        return Err(VaultError::Share(ShareError::TooSlow));
    }
    vault::open(&mut &bytes[..], password)
}

fn affordable(cost: KdfCost) -> bool {
    match cost {
        KdfCost::Argon2 { iterations, memory_bytes, parallelism } => {
            memory_bytes <= MAX_ARGON2_MEMORY
                && memory_bytes.checked_mul(iterations).is_some_and(|work| work <= MAX_ARGON2_WORK)
                && parallelism <= MAX_ARGON2_PARALLELISM
        }
        KdfCost::Aes { rounds } => rounds <= MAX_AES_ROUNDS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(direction: Direction) -> ShareOffer {
        ShareOffer { direction, secret: [7; 32], address: "192.168.1.20:51234".into(), name: "Test phone".into() }
    }

    #[test]
    fn qr_text_round_trips_both_directions() {
        for direction in [Direction::Send, Direction::Receive] {
            let text = offer(direction).to_qr_text();
            assert!(text.starts_with(QR_PREFIX));
            assert_eq!(ShareOffer::from_qr_text(&text), Ok(offer(direction)));
        }
    }

    #[test]
    fn other_texts_are_refused() {
        let pairing = "dlock-pair:{\"v\":1}";
        assert_eq!(ShareOffer::from_qr_text(pairing), Err(ShareError::NotShare));
        assert_eq!(ShareOffer::from_qr_text("dlock-share:{"), Err(ShareError::Damaged));
        let bad_direction = offer(Direction::Send).to_qr_text().replace("\"send\"", "\"steal\"");
        assert_eq!(ShareOffer::from_qr_text(&bad_direction), Err(ShareError::Damaged));
        let newer = offer(Direction::Send).to_qr_text().replace("\"v\":1", "\"v\":2");
        assert_eq!(ShareOffer::from_qr_text(&newer), Err(ShareError::NewerVersion));
    }
}
