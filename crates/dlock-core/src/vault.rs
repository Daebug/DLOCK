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
