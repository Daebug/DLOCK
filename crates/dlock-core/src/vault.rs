//! Create, open, save and safely edit KeePass KDBX 4 vaults.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use keepass::config::{
    CompressionConfig, DatabaseConfig, DatabaseVersion, InnerCipherConfig, KdfConfig, OuterCipherConfig,
};
use keepass::db::{DatabaseSaveError, EntryId, Times};
use keepass::error::{DatabaseKeyError, DatabaseOpenError};
use keepass::{Database, DatabaseKey};

use crate::import::ImportError;
use crate::join::JoinError;
use crate::passkey::PasskeyError;
use crate::share::ShareError;
use crate::merge::MergeError;
use crate::totp::OtpError;

/// KDBX 4.1 — the only version the keepass crate can write.
const KDBX4_MINOR_VERSION: u16 = 1;

/// Fake password for the throwaway vault [`measure_unlock`] times.
const MEASURE_PASSWORD: &str = "measure-unlock";

/// Argon2id cost settings: how long and how much memory unlocking takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub iterations: u64,
    pub memory_bytes: u64,
    pub parallelism: u32,
}

impl Default for KdfParams {
    /// 256 MiB, 2 iterations, 4 lanes: unlocks in ~0.74 s on the slowest test phone (Realme
    /// RMX5353) and ~0.57 s on the Xiaomi 11T, measured with [`measure_unlock`] (see DECISIONS.md).
    fn default() -> Self {
        Self {
            iterations: 2,
            memory_bytes: 256 * 1024 * 1024,
            parallelism: 4,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("the master password is empty")]
    EmptyPassword,

    #[error("wrong master password")]
    WrongPassword,

    #[error("could not open the vault: {0}")]
    Open(#[source] DatabaseOpenError),

    #[error("could not save the vault: {0}")]
    Save(#[from] DatabaseSaveError),

    #[error("could not read or write the vault file: {0}")]
    Io(#[from] std::io::Error),

    #[error("the saved vault did not match after reopening; the previous vault file was kept")]
    VerifyFailed,

    #[error("the vault is locked")]
    Locked,

    #[error("a vault file already exists at this location")]
    AlreadyExists,

    #[error("the entry doesn't exist")]
    EntryNotFound,

    #[error("that isn't a valid Android app name")]
    InvalidAppName,

    #[error("the Recycle Bin is turned off for this vault, so DLOCK won't delete entries (turn it on in KeePassXC: Database → Database Settings → General)")]
    RecycleBinDisabled,

    #[error("the entry or attachment doesn't exist")]
    AttachmentNotFound,

    #[error("the attachment's file is still used by this entry's history, another entry or another name")]
    AttachmentInUse,

    #[error("the entry isn't in Recently Deleted")]
    NotDeleted,

    #[error("this entry has no two-factor code")]
    NoOtp,

    #[error("two-factor code: {0}")]
    Otp(#[from] OtpError),

    #[error("import: {0}")]
    Import(#[from] ImportError),

    #[error("sync: {0}")]
    Merge(#[from] MergeError),

    #[error("first sync: {0}")]
    Join(#[from] JoinError),

    #[error("{0}")]
    Share(#[from] ShareError),

    #[error("{0}")]
    Passkey(#[from] PasskeyError),
}

/// Whether `bytes` start like a KeePass KDBX file (its two signature numbers). Checks a received
/// vault file before it's stored; only the master password can tell if it really opens.
pub fn looks_like_kdbx(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5])
}

/// How much work opening a KDBX 4 file asks for: its key-derivation settings, which anyone who
/// makes the file chooses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfCost {
    /// Argon2d or Argon2id.
    Argon2 { iterations: u64, memory_bytes: u64, parallelism: u32 },
    /// AES-KDF.
    Aes { rounds: u64 },
}

/// The key-derivation settings in a KDBX 4 file's header, read without the password, so a file
/// from someone else can be refused before opening it takes minutes or all memory. `None` if the
/// header isn't KDBX 4 or its settings can't be read.
///
/// Reads like the keepass crate (`format/kdbx4/parse.rs`, `format/variant_dictionary.rs`,
/// `config.rs`): the last settings field (11) counts, and in it the last value of each name, so
/// the settings checked are the ones keepass uses.
pub fn kdf_cost(bytes: &[u8]) -> Option<KdfCost> {
    const VERSION_HEADER: usize = 12;
    const HEADER_END: u8 = 0;
    const HEADER_KDF_PARAMS: u8 = 11;
    if !looks_like_kdbx(bytes) || u16_at(bytes, 10)? != 4 {
        return None;
    }
    let mut pos = VERSION_HEADER;
    let mut params = None;
    loop {
        let field = *bytes.get(pos)?;
        let len = u32_at(bytes, pos + 1)? as usize;
        let start = pos + 5;
        let end = start.checked_add(len)?;
        let value = bytes.get(start..end)?;
        pos = end;
        match field {
            HEADER_END => break,
            HEADER_KDF_PARAMS => params = Some(value),
            _ => {}
        }
    }
    kdf_cost_from_params(params?)
}

/// Reads KeePass's "variant dictionary" holding the key-derivation settings.
fn kdf_cost_from_params(dict: &[u8]) -> Option<KdfCost> {
    const DICT_VERSION: u16 = 0x0100;
    const U32: u8 = 0x04;
    const U64: u8 = 0x05;
    const BYTES: u8 = 0x42;
    const ARGON2D: [u8; 16] = [0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c];
    const ARGON2ID: [u8; 16] = [0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6];
    const AES_KDBX3: [u8; 16] = [0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea];
    const AES_KDBX4: [u8; 16] = [0x7c, 0x02, 0xbb, 0x82, 0x79, 0xa7, 0x4a, 0xc0, 0x92, 0x7d, 0x11, 0x4a, 0x00, 0x64, 0x82, 0x38];

    if u16_at(dict, 0)? != DICT_VERSION {
        return None;
    }
    // (type, name, value); a later value of the same name replaces an earlier one.
    let mut values: Vec<(u8, &[u8], &[u8])> = Vec::new();
    let mut pos = 2;
    while pos + 9 < dict.len() {
        let kind = *dict.get(pos)?;
        let name_len = u32_at(dict, pos + 1)? as usize;
        let name_start = pos + 5;
        let name_end = name_start.checked_add(name_len)?;
        let name = dict.get(name_start..name_end)?;
        let value_len = u32_at(dict, name_end)? as usize;
        let value_start = name_end + 4;
        let value_end = value_start.checked_add(value_len)?;
        let value = dict.get(value_start..value_end)?;
        pos = value_end;
        values.retain(|(_, known, _)| *known != name);
        values.push((kind, name, value));
    }
    // keepass refuses a dictionary without its end marker.
    if *dict.get(pos)? != 0 {
        return None;
    }
    let get = |name: &[u8], kind: u8| values.iter().find(|(k, n, _)| *n == name && *k == kind).map(|(_, _, v)| *v);
    let u64_of = |name: &[u8]| get(name, U64).filter(|v| v.len() == 8).and_then(|v| u64_at(v, 0));
    let uuid = get(b"$UUID", BYTES)?;
    if uuid == ARGON2D || uuid == ARGON2ID {
        let parallelism = get(b"P", U32).filter(|v| v.len() == 4).and_then(|v| u32_at(v, 0))?;
        Some(KdfCost::Argon2 { iterations: u64_of(b"I")?, memory_bytes: u64_of(b"M")?, parallelism })
    } else if uuid == AES_KDBX3 || uuid == AES_KDBX4 {
        Some(KdfCost::Aes { rounds: u64_of(b"R")? })
    } else {
        None
    }
}

fn u16_at(bytes: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(pos..pos.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(pos..pos.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], pos: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(pos..pos.checked_add(8)?)?.try_into().ok()?))
}

/// A new, empty vault: KDBX 4.1, AES-256, Argon2id, recycle bin enabled.
pub fn new_database(kdf: &KdfParams) -> Database {
    let mut config = DatabaseConfig::default();
    config.version = DatabaseVersion::KDB4(KDBX4_MINOR_VERSION);
    config.outer_cipher_config = OuterCipherConfig::AES256;
    config.inner_cipher_config = InnerCipherConfig::ChaCha20;
    config.compression_config = CompressionConfig::GZip;
    config.kdf_config = KdfConfig::Argon2id {
        iterations: kdf.iterations,
        memory: kdf.memory_bytes,
        parallelism: kdf.parallelism,
        version: argon2::Version::Version13,
    };

    let mut db = Database::with_config(config);
    db.root_mut().name = "Root".to_string();
    // The bin group itself is created on first delete, as KeePassXC does.
    db.meta.recyclebin_enabled = Some(true);
    db
}

/// Decrypts a vault. A wrong password is reported as [`VaultError::WrongPassword`].
pub fn open(source: &mut dyn Read, password: &str) -> Result<Database, VaultError> {
    Database::open(source, key(password)?).map_err(|err| match err {
        DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey) => VaultError::WrongPassword,
        other => VaultError::Open(other),
    })
}

/// Encrypts and writes a vault. KDBX 4.0 vaults (e.g. from other apps) are written as KDBX 4.1.
pub fn save(db: &mut Database, destination: &mut dyn Write, password: &str) -> Result<(), VaultError> {
    let key = key(password)?;
    if let DatabaseVersion::KDB4(_) = db.config.version {
        db.config.version = DatabaseVersion::KDB4(KDBX4_MINOR_VERSION);
    }
    db.save(destination, key)?;
    Ok(())
}

/// How long unlocking a vault with these KDF settings takes on this device: the fastest of `runs`
/// attempts (at least one), so a run slowed down by other apps doesn't count. Used to choose
/// settings that unlock in about a second on the slowest device.
pub fn measure_unlock(kdf: &KdfParams, runs: u32) -> Result<Duration, VaultError> {
    let mut bytes = Vec::new();
    save(&mut new_database(kdf), &mut bytes, MEASURE_PASSWORD)?;

    let mut fastest = Duration::MAX;
    for _ in 0..runs.max(1) {
        let start = Instant::now();
        let db = open(&mut &bytes[..], MEASURE_PASSWORD)?;
        fastest = fastest.min(start.elapsed());
        drop(db);
    }
    Ok(fastest)
}

/// Removes the attachment `name` from the current version of an entry.
///
/// keepass's own `remove_attachment_*` also deletes the file when the entry's history or another
/// entry still uses it, leaving them pointing at nothing. So this only removes an attachment that
/// nothing else uses, and returns [`VaultError::AttachmentInUse`] (changing nothing) otherwise.
pub fn remove_attachment(db: &mut Database, entry_id: EntryId, name: &str) -> Result<(), VaultError> {
    // keepass doesn't rebuild which entries use each attachment after opening a file; this does,
    // and drops attachments nothing uses (they would only be dead weight in the file).
    db.remove_unused_attachments();

    let entry = db.entry(entry_id).ok_or(VaultError::AttachmentNotFound)?;
    let attachment = entry.attachment_by_name(name).ok_or(VaultError::AttachmentNotFound)?;
    // One user means only this entry's current version; it may still use the same stored file
    // under a second name (KeePassXC stores identical files once).
    let only_user = attachment.entries(true).count() == 1
        && entry.attachments().filter(|other| other.id() == attachment.id()).count() == 1;
    if !only_user {
        return Err(VaultError::AttachmentInUse);
    }

    if let Some(mut entry) = db.entry_mut(entry_id) {
        entry.remove_attachment_by_name(name);
        entry.times.last_modification = Some(Times::now());
    }
    Ok(())
}

fn key(password: &str) -> Result<DatabaseKey, VaultError> {
    if password.is_empty() {
        return Err(VaultError::EmptyPassword);
    }
    Ok(DatabaseKey::new().with_password(password))
}
