//! Safe-save tests: temp file, verification, atomic replace and numbered backups.
//! All data here is fake. Each test works in its own folder under Cargo's test temp directory.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{fast_kdf, PASSWORD};
use dlock_core::vault::{self, VaultError};
use dlock_core::vault_file::{self, backup_path, DEFAULT_BACKUPS};
use keepass::db::{fields, CustomDataItem, CustomDataValue, EntryId, Value};
use keepass::Database;

/// An empty folder for one test, cleared from any earlier run.
fn test_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("vault_file").join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clear test folder");
    }
    fs::create_dir_all(&dir).expect("create test folder");
    dir
}

/// A vault with one entry; its title tells the saved versions apart.
fn titled_vault() -> (Database, EntryId) {
    let mut db = vault::new_database(&fast_kdf());
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| e.set_unprotected(fields::TITLE, "Version 1"))
        .id();
    (db, id)
}

fn set_title(db: &mut Database, id: EntryId, title: &str) {
    db.entry_mut(id).expect("entry").edit(|e| e.set_unprotected(fields::TITLE, title));
}

fn title_in_file(path: &Path, id: EntryId) -> String {
    let db = vault_file::open(path, PASSWORD).expect("open vault file");
    db.entry(id).expect("entry").get_title().expect("title").to_string()
}

#[test]
fn first_save_creates_vault_without_temp_or_backup() {
    let dir = test_dir("first_save");
    let path = dir.join("vault.kdbx");
    let (mut db, id) = titled_vault();

    vault_file::save(&mut db, &path, PASSWORD, DEFAULT_BACKUPS).expect("save");

    assert_eq!(title_in_file(&path, id), "Version 1");
    assert!(!dir.join("vault.kdbx.tmp").exists());
    assert!(!backup_path(&path, 1).exists());
}

#[test]
fn each_save_backs_up_the_previous_version() {
    let dir = test_dir("backups");
    let path = dir.join("vault.kdbx");
    let (mut db, id) = titled_vault();

    for version in 1..=12 {
        set_title(&mut db, id, &format!("Version {version}"));
        vault_file::save(&mut db, &path, PASSWORD, DEFAULT_BACKUPS).expect("save");
    }

    assert_eq!(title_in_file(&path, id), "Version 12");
    for n in 1..=DEFAULT_BACKUPS {
        assert_eq!(title_in_file(&backup_path(&path, n), id), format!("Version {}", 12 - n));
    }
    assert!(!backup_path(&path, DEFAULT_BACKUPS + 1).exists());
    assert!(!dir.join("vault.kdbx.tmp").exists());
}

#[test]
fn zero_backups_keeps_none() {
    let dir = test_dir("zero_backups");
    let path = dir.join("vault.kdbx");
    let (mut db, _) = titled_vault();

    vault_file::save(&mut db, &path, PASSWORD, 0).expect("first save");
    vault_file::save(&mut db, &path, PASSWORD, 0).expect("second save");

    let files: Vec<_> = fs::read_dir(&dir).expect("list folder").map(|f| f.expect("file").file_name()).collect();
    assert_eq!(files, vec!["vault.kdbx"]);
}

#[test]
fn failed_save_keeps_previous_vault_and_backups() {
    let dir = test_dir("failed_save");
    let path = dir.join("vault.kdbx");
    let (mut db, id) = titled_vault();
    vault_file::save(&mut db, &path, PASSWORD, DEFAULT_BACKUPS).expect("first save");
    vault_file::save(&mut db, &path, PASSWORD, DEFAULT_BACKUPS).expect("second save");
    let vault_before = fs::read(&path).expect("read vault");
    let backup_before = fs::read(backup_path(&path, 1)).expect("read backup");

    // A folder where the temp file should go makes writing it fail.
    fs::create_dir(dir.join("vault.kdbx.tmp")).expect("block temp file");
    set_title(&mut db, id, "Version 2");
    let result = vault_file::save(&mut db, &path, PASSWORD, DEFAULT_BACKUPS);

    assert!(matches!(result, Err(VaultError::Io(_))), "got {result:?}");
    assert_eq!(fs::read(&path).expect("read vault"), vault_before);
    assert_eq!(fs::read(backup_path(&path, 1)).expect("read backup"), backup_before);
    assert!(!backup_path(&path, 2).exists());
}

#[test]
fn empty_password_save_touches_nothing() {
    let dir = test_dir("empty_password");
    let path = dir.join("vault.kdbx");
    let (mut db, _) = titled_vault();
    vault_file::save(&mut db, &path, PASSWORD, DEFAULT_BACKUPS).expect("first save");
    let vault_before = fs::read(&path).expect("read vault");

    let result = vault_file::save(&mut db, &path, "", DEFAULT_BACKUPS);

    assert!(matches!(result, Err(VaultError::EmptyPassword)), "got {result:?}");
    assert_eq!(fs::read(&path).expect("read vault"), vault_before);
    assert!(!backup_path(&path, 1).exists());
    assert!(!dir.join("vault.kdbx.tmp").exists());
}

#[test]
fn missing_folder_is_an_io_error() {
    let dir = test_dir("missing_folder");
    let path = dir.join("missing").join("vault.kdbx");
    let (mut db, _) = titled_vault();

    let result = vault_file::save(&mut db, &path, PASSWORD, DEFAULT_BACKUPS);

    assert!(matches!(result, Err(VaultError::Io(_))), "got {result:?}");
    assert!(!dir.join("missing").exists());
}

#[test]
fn stale_temp_file_is_replaced() {
    let dir = test_dir("stale_temp");
    let path = dir.join("vault.kdbx");
    fs::write(dir.join("vault.kdbx.tmp"), b"left over from a crash").expect("write stale temp file");
    let (mut db, id) = titled_vault();

    vault_file::save(&mut db, &path, PASSWORD, DEFAULT_BACKUPS).expect("save");

    assert_eq!(title_in_file(&path, id), "Version 1");
    assert!(!dir.join("vault.kdbx.tmp").exists());
}

#[test]
fn open_reports_wrong_password_and_missing_file() {
    let dir = test_dir("open_errors");
    let path = dir.join("vault.kdbx");
    let (mut db, _) = titled_vault();
    vault_file::save(&mut db, &path, PASSWORD, DEFAULT_BACKUPS).expect("save");

    let wrong = vault_file::open(&path, "wrong password");
    assert!(matches!(wrong, Err(VaultError::WrongPassword)), "got {wrong:?}");
    let missing = vault_file::open(&dir.join("missing.kdbx"), PASSWORD);
    assert!(matches!(missing, Err(VaultError::Io(_))), "got {missing:?}");
}

/// Cases where the reopened vault differs from the one in memory in ways that aren't data loss
/// (renumbered attachments, base64-like custom data, history after a move). Verification must
/// still pass, and the data must survive.
#[test]
fn verification_accepts_known_keepass_differences() {
    let dir = test_dir("known_differences");
    let path = dir.join("vault.kdbx");
    let mut db = vault::new_database(&fast_kdf());
    let fake_text = || CustomDataItem {
        // Valid base64, so keepass reads it back as binary.
        value: Some(CustomDataValue::String("fake".to_string())),
        last_modification_time: None,
    };
    db.meta.custom_data.insert("dlock-test".to_string(), fake_text());
    let other_group = db.root_mut().add_group().edit(|g| g.name = "Other".to_string()).id();
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected(fields::TITLE, "Example Login");
            e.custom_data.insert("dlock-test".to_string(), fake_text());
            e.add_attachment("a.txt", Value::unprotected(b"first".to_vec()));
            e.add_attachment("b.txt", Value::unprotected(b"second".to_vec()));
            e.set_icon_custom_new(b"fake icon".to_vec());
        })
        .id();
    // Removing and replacing attachments leaves gaps in the attachment IDs. Replacing is done before
    // any history exists: keepass would also drop the old file from history versions (PROGRESS.md).
    vault::remove_attachment(&mut db, id, "a.txt").expect("remove a.txt");
    db.entry_mut(id).expect("entry").edit(|e| {
        e.add_attachment("b.txt", Value::unprotected(b"replaced".to_vec()));
    });
    db.entry_mut(id)
        .expect("entry")
        .track_changes()
        .edit(|e| e.set_protected(fields::PASSWORD, "Test123!"));
    db.entry_mut(id).expect("entry").move_to(other_group).expect("move entry");

    vault_file::save(&mut db, &path, PASSWORD, DEFAULT_BACKUPS).expect("first save");
    vault_file::save(&mut db, &path, PASSWORD, DEFAULT_BACKUPS).expect("second save");

    let reopened = vault_file::open(&path, PASSWORD).expect("open");
    let entry = reopened.entry(id).expect("entry");
    assert!(entry.attachment_by_name("a.txt").is_none());
    assert_eq!(entry.attachment_by_name("b.txt").expect("b.txt").data.get().as_slice(), b"replaced");
    assert_eq!(entry.custom_icon().expect("custom icon").data, b"fake icon");
    assert!(entry.custom_data.contains_key("dlock-test"));
    assert_eq!(entry.parent().id(), other_group);
    assert_eq!(entry.historical(0).expect("history").get(fields::PASSWORD), None);
    assert_eq!(entry.get(fields::PASSWORD), Some("Test123!"));
    assert!(reopened.meta.custom_data.contains_key("dlock-test"));
}
