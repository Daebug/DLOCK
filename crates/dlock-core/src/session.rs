//! The vault the app works with: locked (only its file path is known) or unlocked (decrypted in
//! memory, together with the master password needed to re-encrypt it on every save).

use std::fmt;
use std::path::{Path, PathBuf};

use keepass::Database;
use secrecy::{ExposeSecret, SecretString};

use crate::vault::{self, KdfParams, VaultError};
use crate::vault_file::{self, DEFAULT_BACKUPS};

pub struct Session {
    path: PathBuf,
    unlocked: Option<Unlocked>,
}

struct Unlocked {
    db: Database,
    /// Wiped from memory when dropped (on lock).
    password: SecretString,
}

impl Session {
    /// A locked session for the vault file at `path`.
    pub fn locked(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            unlocked: None,
        }
    }

    /// Creates a new, empty vault file at `path` and returns it unlocked.
    /// Refuses to overwrite an existing file.
    pub fn create(
        path: impl Into<PathBuf>,
        password: SecretString,
        kdf: &KdfParams,
    ) -> Result<Self, VaultError> {
        let path = path.into();
        if path.try_exists()? {
            return Err(VaultError::AlreadyExists);
        }
        let mut db = vault::new_database(kdf);
        vault_file::save(&mut db, &path, password.expose_secret(), DEFAULT_BACKUPS)?;
        Ok(Self {
            path,
            unlocked: Some(Unlocked { db, password }),
        })
    }

    /// Decrypts the vault file. On any error (e.g. a wrong password) the session stays as it was.
    pub fn unlock(&mut self, password: SecretString) -> Result<(), VaultError> {
        let db = vault_file::open(&self.path, password.expose_secret())?;
        self.unlocked = Some(Unlocked { db, password });
        Ok(())
    }

    /// Drops the decrypted vault and wipes the master password from memory.
    /// Unsaved changes are discarded, so call [`Session::save`] after every edit.
    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn vault(&self) -> Result<&Database, VaultError> {
        self.unlocked.as_ref().map(|u| &u.db).ok_or(VaultError::Locked)
    }

    /// The master password of the unlocked vault. Only for encrypting it with the phone's Keystore
    /// for fingerprint unlock and for opening another device's copy of the vault during sync;
    /// never shown, logged or sent to the UI.
    pub fn master_password(&self) -> Result<&SecretString, VaultError> {
        self.unlocked.as_ref().map(|u| &u.password).ok_or(VaultError::Locked)
    }

    pub fn vault_mut(&mut self) -> Result<&mut Database, VaultError> {
        self.unlocked.as_mut().map(|u| &mut u.db).ok_or(VaultError::Locked)
    }

    /// Applies `change` to the vault and safely saves it. If the change or the save fails, the vault
    /// in memory is put back as it was, so it always matches the file on disk.
    pub fn edit<R>(
        &mut self,
        change: impl FnOnce(&mut Database) -> Result<R, VaultError>,
    ) -> Result<R, VaultError> {
        let unlocked = self.unlocked.as_mut().ok_or(VaultError::Locked)?;
        let before = unlocked.db.clone();
        let result = change(&mut unlocked.db).and_then(|value| {
            vault_file::save(&mut unlocked.db, &self.path, unlocked.password.expose_secret(), DEFAULT_BACKUPS)?;
            Ok(value)
        });
        if result.is_err() {
            unlocked.db = before;
        }
        result
    }

    /// Replaces the unlocked vault with `db`, encrypted with `password` from now on (the first sync
    /// takes the laptop's vault and master password). Safely saved with backups; on error the
    /// session stays as it was.
    pub fn replace(&mut self, mut db: Database, password: SecretString) -> Result<(), VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        vault_file::save(&mut db, &self.path, password.expose_secret(), DEFAULT_BACKUPS)?;
        self.unlocked = Some(Unlocked { db, password });
        Ok(())
    }

    /// Safely saves the vault to its file, keeping backups (see [`vault_file::save`]).
    pub fn save(&mut self) -> Result<(), VaultError> {
        let unlocked = self.unlocked.as_mut().ok_or(VaultError::Locked)?;
        vault_file::save(&mut unlocked.db, &self.path, unlocked.password.expose_secret(), DEFAULT_BACKUPS)
    }
}

/// Shows only the path and whether the vault is unlocked; a derived `Debug` would print its contents.
impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("path", &self.path)
            .field("unlocked", &self.is_unlocked())
            .finish()
    }
}
