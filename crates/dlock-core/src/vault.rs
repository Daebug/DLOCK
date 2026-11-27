//! Create, open and save KeePass KDBX 4 vaults.

use std::io::{Read, Write};

use keepass::config::{
    CompressionConfig, DatabaseConfig, DatabaseVersion, InnerCipherConfig, KdfConfig, OuterCipherConfig,
};
use keepass::db::DatabaseSaveError;
use keepass::error::{DatabaseKeyError, DatabaseOpenError};
use keepass::{Database, DatabaseKey};

/// KDBX 4.1 — the only version the keepass crate can write.
const KDBX4_MINOR_VERSION: u16 = 1;

/// Argon2id cost settings: how long and how much memory unlocking takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub iterations: u64,
    pub memory_bytes: u64,
    pub parallelism: u32,
}

impl Default for KdfParams {
    /// Provisional values; to be tuned to ~0.5–1 s unlock on the slowest phone.
    fn default() -> Self {
        Self {
            iterations: 2,
            memory_bytes: 64 * 1024 * 1024,
            parallelism: 2,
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

fn key(password: &str) -> Result<DatabaseKey, VaultError> {
    if password.is_empty() {
        return Err(VaultError::EmptyPassword);
    }
    Ok(DatabaseKey::new().with_password(password))
}
