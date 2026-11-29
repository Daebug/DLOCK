//! Lock/unlock session tests. All data here is fake.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{fast_kdf, PASSWORD};
use dlock_core::session::Session;
use dlock_core::vault::VaultError;
use dlock_core::vault_file::{self, backup_path};
use dlock_core::{ExposeSecret, SecretString};
use keepass::db::fields;
use keepass::Database;

/// Path of a not-yet-existing vault in an empty folder for one test.
fn vault_path(test_name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("session").join(test_name);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clear test folder");
    }
    fs::create_dir_all(&dir).expect("create test folder");
    dir.join("vault.kdbx")
}

fn password() -> SecretString {
    SecretString::from(PASSWORD)
}

fn add_entry(db: &mut Database, title: &str) {
    db.root_mut().add_entry().edit(|e| {
        e.set_unprotected(fields::TITLE, title);
        e.set_protected(fields::PASSWORD, "Test123!");
    });
}

fn titles(db: &Database) -> Vec<String> {
    let mut titles: Vec<String> =
        db.iter_all_entries().filter_map(|e| e.get_title().map(str::to_string)).collect();
    titles.sort();
    titles
}

/// A created vault with one saved entry, "Saved Login".
fn session_with_saved_entry(test_name: &str) -> Session {
    let mut session = Session::create(vault_path(test_name), password(), &fast_kdf()).expect("create");
    add_entry(session.vault_mut().expect("unlocked"), "Saved Login");
    session.save().expect("save");
    session
}

#[test]
fn create_writes_an_unlocked_vault() {
    let path = vault_path("create");

    let session = Session::create(&path, password(), &fast_kdf()).expect("create");

    assert!(session.is_unlocked());
    assert_eq!(session.path(), path);
    assert!(vault_file::open(&path, PASSWORD).is_ok());
}

#[test]
fn create_refuses_to_overwrite_an_existing_file() {
    let path = vault_path("create_existing");
    fs::write(&path, b"existing file").expect("write existing file");

    let result = Session::create(&path, password(), &fast_kdf());

    assert!(matches!(result, Err(VaultError::AlreadyExists)), "got {result:?}");
    assert_eq!(fs::read(&path).expect("read file"), b"existing file");
}

#[test]
fn save_writes_edits_and_keeps_a_backup() {
    let mut session = session_with_saved_entry("save");
    add_entry(session.vault_mut().expect("unlocked"), "Second Login");

    session.save().expect("save");

    let on_disk = vault_file::open(session.path(), PASSWORD).expect("open vault file");
    assert_eq!(titles(&on_disk), ["Saved Login", "Second Login"]);
    let backup = vault_file::open(&backup_path(session.path(), 1), PASSWORD).expect("open backup");
    assert_eq!(titles(&backup), ["Saved Login"]);
}

#[test]
fn master_password_is_available_only_while_unlocked() {
    let mut session = session_with_saved_entry("master_password");
    assert_eq!(session.master_password().expect("unlocked").expose_secret(), PASSWORD);

    session.lock();
    assert!(matches!(session.master_password(), Err(VaultError::Locked)));
}

#[test]
fn locked_session_refuses_access() {
    let mut session = session_with_saved_entry("locked");

    session.lock();

    assert!(!session.is_unlocked());
    assert!(matches!(session.vault(), Err(VaultError::Locked)));
    assert!(matches!(session.vault_mut(), Err(VaultError::Locked)));
    assert!(matches!(session.save(), Err(VaultError::Locked)));
}

#[test]
fn lock_discards_unsaved_changes() {
    let mut session = session_with_saved_entry("discard");
    add_entry(session.vault_mut().expect("unlocked"), "Unsaved Login");

    session.lock();
    session.unlock(password()).expect("unlock");

    assert_eq!(titles(session.vault().expect("unlocked")), ["Saved Login"]);
}

#[test]
fn wrong_or_empty_password_keeps_it_locked() {
    let mut session = session_with_saved_entry("wrong_password");
    session.lock();

    let wrong = session.unlock(SecretString::from("wrong password"));
    assert!(matches!(wrong, Err(VaultError::WrongPassword)), "got {wrong:?}");
    let empty = session.unlock(SecretString::from(""));
    assert!(matches!(empty, Err(VaultError::EmptyPassword)), "got {empty:?}");
    assert!(!session.is_unlocked());

    session.unlock(password()).expect("unlock");
    assert_eq!(titles(session.vault().expect("unlocked")), ["Saved Login"]);
}

#[test]
fn failed_unlock_keeps_the_unlocked_vault() {
    let mut session = session_with_saved_entry("failed_unlock_while_unlocked");

    let result = session.unlock(SecretString::from("wrong password"));

    assert!(matches!(result, Err(VaultError::WrongPassword)), "got {result:?}");
    assert!(session.is_unlocked());
    assert_eq!(titles(session.vault().expect("unlocked")), ["Saved Login"]);
}

#[test]
fn unlock_of_missing_file_is_an_io_error() {
    let mut session = Session::locked(vault_path("missing_file"));

    let result = session.unlock(password());

    assert!(matches!(result, Err(VaultError::Io(_))), "got {result:?}");
    assert!(!session.is_unlocked());
}

#[test]
fn debug_output_hides_vault_contents() {
    let session = session_with_saved_entry("debug");

    let debug = format!("{session:?}");

    assert!(debug.contains("unlocked: true"), "{debug}");
    assert!(!debug.contains("Saved Login"), "{debug}");
    assert!(!debug.contains(PASSWORD), "{debug}");
}

#[test]
fn edit_saves_the_change() {
    let mut session = session_with_saved_entry("edit");

    let count = session
        .edit(|db| {
            add_entry(db, "Edited Login");
            Ok(db.num_entries())
        })
        .expect("edit");

    assert_eq!(count, 2);
    let on_disk = vault_file::open(session.path(), PASSWORD).expect("open vault file");
    assert_eq!(titles(&on_disk), ["Edited Login", "Saved Login"]);
}

#[test]
fn failed_edit_save_restores_the_vault_in_memory() {
    let mut session = session_with_saved_entry("edit_save_fails");
    // A folder where the temp file should go makes the save fail.
    fs::create_dir(session.path().with_extension("kdbx.tmp")).expect("block temp file");

    let result = session.edit(|db| {
        add_entry(db, "Never Saved");
        Ok(())
    });

    assert!(matches!(result, Err(VaultError::Io(_))), "got {result:?}");
    assert_eq!(titles(session.vault().expect("unlocked")), ["Saved Login"]);
}

#[test]
fn failed_change_is_not_saved_and_is_undone() {
    let mut session = session_with_saved_entry("edit_change_fails");
    let before = fs::read(session.path()).expect("read vault");

    let result: Result<(), VaultError> = session.edit(|db| {
        add_entry(db, "Half Done");
        Err(VaultError::EntryNotFound)
    });

    assert!(matches!(result, Err(VaultError::EntryNotFound)), "got {result:?}");
    assert_eq!(titles(session.vault().expect("unlocked")), ["Saved Login"]);
    assert_eq!(fs::read(session.path()).expect("read vault"), before);
}

#[test]
fn locked_session_refuses_edit() {
    let mut session = session_with_saved_entry("edit_locked");
    session.lock();
    assert!(matches!(session.edit(|_| Ok(())), Err(VaultError::Locked)));
}
