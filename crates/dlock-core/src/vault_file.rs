//! Opening and safely saving vault files.
//!
//! A save never touches the vault file until the new version is proven good: it is written to
//! `<vault>.tmp`, read back and decrypted, compared with the vault in memory, and only then moved
//! over the old file. The old file is first copied to backup 1 (`vault.1.bak.kdbx` for
//! `vault.kdbx`), older backups shift to `vault.2.bak.kdbx`, `vault.3.bak.kdbx`, ... and the oldest
//! beyond the limit is deleted. Backups keep the `.kdbx` extension so KeePassXC opens them directly.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};

use keepass::db::{CustomDataItem, CustomDataValue, EntryRef, Group, Meta};
use keepass::Database;

use crate::vault::{self, VaultError};

/// How many `.bak` copies [`save`] keeps unless told otherwise.
pub const DEFAULT_BACKUPS: usize = 10;

/// Decrypts the vault file at `path`.
pub fn open(path: &Path, password: &str) -> Result<Database, VaultError> {
    let mut file = BufReader::new(File::open(path)?);
    vault::open(&mut file, password)
}

/// Encrypts `db` and replaces the vault file at `path`, keeping the last `keep_backups` versions
/// as backup files (0 keeps none, see [`backup_path`]). On any error the previous vault file and backups are left as
/// they were.
pub fn save(db: &mut Database, path: &Path, password: &str, keep_backups: usize) -> Result<(), VaultError> {
    let mut bytes = Vec::new();
    vault::save(db, &mut bytes, password)?;

    let tmp = with_suffix(path, ".tmp");
    let result = write_verified(db, &bytes, &tmp, password).and_then(|()| {
        if path.try_exists()? {
            rotate_backups(path, keep_backups)?;
        }
        fs::rename(&tmp, path)?;
        Ok(sync_parent_dir(path)?)
    });
    if result.is_err() {
        // Best effort: the temp file only ever holds encrypted data, and the next save overwrites it.
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Path of backup number `n` (1 = newest) of the vault at `path`: `vault.kdbx` → `vault.1.bak.kdbx`.
pub fn backup_path(path: &Path, n: usize) -> PathBuf {
    let mut name = path.file_stem().unwrap_or_default().to_owned();
    name.push(format!(".{n}.bak"));
    if let Some(extension) = path.extension() {
        name.push(".");
        name.push(extension);
    }
    path.with_file_name(name)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name: OsString = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Writes the encrypted vault to `tmp`, flushes it to disk, then checks that the file holds exactly
/// those bytes and decrypts to the same content as `db`.
fn write_verified(db: &Database, bytes: &[u8], tmp: &Path, password: &str) -> Result<(), VaultError> {
    let mut file = File::create(tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    let written = fs::read(tmp)?;
    if written != bytes {
        return Err(VaultError::VerifyFailed);
    }
    let reopened = vault::open(&mut &written[..], password).map_err(|_| VaultError::VerifyFailed)?;
    if !same_content(db, &reopened) {
        return Err(VaultError::VerifyFailed);
    }
    Ok(())
}

/// Shifts backup `n` to `n + 1`, dropping the oldest, then copies the current vault to backup 1.
/// Copying (not moving) means a complete vault file exists at `path` at every moment.
fn rotate_backups(path: &Path, keep: usize) -> io::Result<()> {
    if keep == 0 {
        return Ok(());
    }
    remove_if_exists(&backup_path(path, keep))?;
    for n in (1..keep).rev() {
        let from = backup_path(path, n);
        if from.try_exists()? {
            fs::rename(&from, backup_path(path, n + 1))?;
        }
    }
    fs::copy(path, backup_path(path, 1))?;
    Ok(())
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Makes the rename itself survive a power loss. Only possible on Unix (including Android);
/// Windows can't open a folder as a file.
#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> io::Result<()> {
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// True if two vaults hold the same data. Plain `==` can't be used because keepass renumbers
/// attachment IDs on save and doesn't rebuild attachment back-references on open, so attachments
/// are compared by entry and name. Custom-data values are compared with one exception, see
/// [`same_custom_data`].
///
/// Assumes every attachment an entry (or history version) names still exists: keepass panics when
/// reading a missing one. Its `remove_attachment_*` methods can break this (see PROGRESS.md).
fn same_content(a: &Database, b: &Database) -> bool {
    a.config == b.config
        && same_meta(&a.meta, &b.meta)
        && a.deleted_objects == b.deleted_objects
        && a.num_groups() == b.num_groups()
        && a.num_entries() == b.num_entries()
        && a.num_custom_icons() == b.num_custom_icons()
        && a.iter_all_custom_icons().all(|icon| {
            b.custom_icon(icon.id()).is_some_and(|other| {
                icon.name == other.name
                    && icon.last_modification_time == other.last_modification_time
                    && icon.data == other.data
            })
        })
        && a.iter_all_groups().all(|group| b.group(group.id()).is_some_and(|other| same_group(&group, &other)))
        && a.iter_all_entries().all(|entry| {
            b.entry(entry.id()).is_some_and(|other| {
                // Only current versions have a location; history versions keep whatever parent
                // they had when recorded, which isn't stored in the file.
                entry.parent().id() == other.parent().id()
                    && entry.previous_parent().map(|g| g.id()) == other.previous_parent().map(|g| g.id())
                    && same_entry(&entry, &other)
            })
        })
}

fn same_meta(a: &Meta, b: &Meta) -> bool {
    let without_custom_data = |meta: &Meta| {
        let mut meta = meta.clone();
        meta.custom_data.clear();
        meta
    };
    same_custom_data(&a.custom_data, &b.custom_data) && without_custom_data(a) == without_custom_data(b)
}

fn same_group(a: &Group, b: &Group) -> bool {
    let without_custom_data = |group: &Group| {
        let mut group = group.clone();
        group.custom_data.clear();
        group
    };
    same_custom_data(&a.custom_data, &b.custom_data) && without_custom_data(a) == without_custom_data(b)
}

/// Compares an entry's data, attachments and history (not its location).
fn same_entry(a: &EntryRef<'_>, b: &EntryRef<'_>) -> bool {
    let history_len = |entry: &EntryRef<'_>| entry.history.as_ref().map_or(0, |h| h.get_entries().len());

    a.fields == b.fields
        && a.autotype == b.autotype
        && a.tags == b.tags
        && a.times == b.times
        && a.icon() == b.icon()
        && a.foreground_color == b.foreground_color
        && a.background_color == b.background_color
        && a.override_url == b.override_url
        && a.quality_check == b.quality_check
        && same_custom_data(&a.custom_data, &b.custom_data)
        && a.attachments_named().count() == b.attachments_named().count()
        && a.attachments_named().all(|(name, attachment)| {
            b.attachment_by_name(name).is_some_and(|other| attachment.data == other.data)
        })
        && history_len(a) == history_len(b)
        && (0..history_len(a)).all(|i| match (a.historical(i), b.historical(i)) {
            (Some(version), Some(other)) => same_entry(&version, &other),
            _ => false,
        })
}

/// Same keys, times and values, except that text and binary values always count as equal:
/// keepass reads custom-data text that happens to be valid base64 back as binary (see DECISIONS.md).
fn same_custom_data(a: &HashMap<String, CustomDataItem>, b: &HashMap<String, CustomDataItem>) -> bool {
    a.len() == b.len()
        && a.iter().all(|(key, item)| {
            b.get(key).is_some_and(|other| {
                item.last_modification_time == other.last_modification_time
                    && match (&item.value, &other.value) {
                        (Some(CustomDataValue::String(_)), Some(CustomDataValue::Binary(_)))
                        | (Some(CustomDataValue::Binary(_)), Some(CustomDataValue::String(_))) => true,
                        (value, other_value) => value == other_value,
                    }
            })
        })
}

#[cfg(test)]
mod tests {
    use keepass::db::{fields, EntryId, Value};

    use super::*;
    use crate::vault::KdfParams;

    const PASSWORD: &str = "Test123!";

    /// A small vault with one entry that has history, a tag and an attachment, plus one other group.
    fn sample() -> (Database, EntryId) {
        let mut db = vault::new_database(&KdfParams {
            iterations: 1,
            memory_bytes: 1024 * 1024,
            parallelism: 1,
        });
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected(fields::TITLE, "Example Login");
                e.set_protected(fields::PASSWORD, "Test123!");
                e.tags = vec!["test".to_string()];
                e.add_attachment("hello.txt", Value::unprotected(b"hello".to_vec()));
            })
            .id();
        db.entry_mut(id)
            .expect("entry")
            .track_changes()
            .edit(|e| e.set_protected(fields::PASSWORD, "Test456!"));
        db.root_mut().add_group().edit(|g| g.name = "Wi-Fi".to_string());
        (db, id)
    }

    fn changed(edit: impl FnOnce(&mut Database, EntryId)) -> bool {
        let (db, id) = sample();
        let mut other = db.clone();
        edit(&mut other, id);
        same_content(&db, &other)
    }

    #[test]
    fn backup_names_keep_the_kdbx_extension() {
        let folder = Path::new("vaults");
        assert_eq!(backup_path(&folder.join("vault.kdbx"), 1), folder.join("vault.1.bak.kdbx"));
        assert_eq!(backup_path(&folder.join("my.vault.kdbx"), 10), folder.join("my.vault.10.bak.kdbx"));
        assert_eq!(backup_path(&folder.join("vault"), 2), folder.join("vault.2.bak"));
    }

    #[test]
    fn identical_vaults_match() {
        let (db, _) = sample();
        assert!(same_content(&db, &db.clone()));
    }

    #[test]
    fn saved_and_reopened_vault_matches() {
        let (mut db, _) = sample();
        let mut bytes = Vec::new();
        vault::save(&mut db, &mut bytes, PASSWORD).expect("save");
        let reopened = vault::open(&mut &bytes[..], PASSWORD).expect("reopen");
        assert!(same_content(&db, &reopened));
    }

    #[test]
    fn changed_password_does_not_match() {
        assert!(!changed(|db, id| {
            db.entry_mut(id).expect("entry").edit(|e| e.set_protected(fields::PASSWORD, "Other1!"));
        }));
    }

    #[test]
    fn changed_protection_does_not_match() {
        assert!(!changed(|db, id| {
            db.entry_mut(id).expect("entry").edit(|e| e.set_unprotected(fields::PASSWORD, "Test456!"));
        }));
    }

    #[test]
    fn changed_tag_does_not_match() {
        assert!(!changed(|db, id| {
            db.entry_mut(id).expect("entry").edit(|e| e.tags.clear());
        }));
    }

    #[test]
    fn changed_attachment_does_not_match() {
        assert!(!changed(|db, id| {
            db.entry_mut(id)
                .expect("entry")
                .edit(|e| {
                    e.add_attachment("hello.txt", Value::unprotected(b"other".to_vec()));
                });
        }));
    }

    #[test]
    fn dropped_history_does_not_match() {
        assert!(!changed(|db, id| {
            db.entry_mut(id).expect("entry").edit(|e| {
                if let Some(history) = e.history.as_mut() {
                    *history = Default::default();
                }
            });
        }));
    }

    #[test]
    fn missing_entry_does_not_match() {
        assert!(!changed(|db, id| db.entry_mut(id).expect("entry").remove()));
    }

    #[test]
    fn extra_group_does_not_match() {
        assert!(!changed(|db, _| {
            db.root_mut().add_group();
        }));
    }

    #[test]
    fn custom_data_text_and_binary_count_as_equal() {
        let item = |value| CustomDataItem {
            value: Some(value),
            last_modification_time: None,
        };
        let text = HashMap::from([("k".to_string(), item(CustomDataValue::String("fake".to_string())))]);
        let binary = HashMap::from([("k".to_string(), item(CustomDataValue::Binary(vec![1, 2])))]);
        let other_text = HashMap::from([("k".to_string(), item(CustomDataValue::String("other".to_string())))]);
        assert!(same_custom_data(&text, &binary));
        assert!(!same_custom_data(&text, &other_text));
        assert!(!same_custom_data(&text, &HashMap::new()));
    }
}
