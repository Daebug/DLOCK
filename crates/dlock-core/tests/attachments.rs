//! Tests for `vault::remove_attachment`, which guards against keepass deleting attachments that an
//! entry's history or another entry still uses. All data here is fake.

mod common;

use common::{fast_kdf, PASSWORD};
use dlock_core::vault::{self, VaultError};
use dlock_core::vault_file::{self, DEFAULT_BACKUPS};
use keepass::db::{fields, EntryId, Times, Value};
use keepass::Database;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-fixtures/keepassxc-sample.kdbx");

/// A vault with one entry holding `hello.txt` and `other.txt`, and no history yet.
fn vault_with_attachments() -> (Database, EntryId) {
    let mut db = vault::new_database(&fast_kdf());
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected(fields::TITLE, "Example Login");
            e.add_attachment("hello.txt", Value::unprotected(b"hello".to_vec()));
            e.add_attachment("other.txt", Value::unprotected(b"other".to_vec()));
        })
        .id();
    (db, id)
}

fn attachment_data(db: &Database, id: EntryId, name: &str) -> Option<Vec<u8>> {
    let entry = db.entry(id)?;
    let attachment = entry.attachment_by_name(name)?;
    Some(attachment.data.get().clone())
}

fn save_and_reopen(db: &mut Database, test_name: &str) -> Database {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("attachments").join(test_name);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("clear test folder");
    }
    std::fs::create_dir_all(&dir).expect("create test folder");
    let path = dir.join("vault.kdbx");
    vault_file::save(db, &path, PASSWORD, DEFAULT_BACKUPS).expect("safe-save");
    vault_file::open(&path, PASSWORD).expect("reopen")
}

#[test]
fn removes_an_attachment_only_the_current_version_uses() {
    let (mut db, id) = vault_with_attachments();
    db.entry_mut(id).expect("entry").times.last_modification = Some(Times::epoch());

    vault::remove_attachment(&mut db, id, "hello.txt").expect("remove");

    assert_eq!(attachment_data(&db, id, "hello.txt"), None);
    assert_eq!(attachment_data(&db, id, "other.txt").as_deref(), Some(&b"other"[..]));
    assert_eq!(db.num_attachments(), 1);
    assert_ne!(db.entry(id).expect("entry").times.last_modification, Some(Times::epoch()));

    let reopened = save_and_reopen(&mut db, "removes_unused");
    assert_eq!(attachment_data(&reopened, id, "hello.txt"), None);
    assert_eq!(attachment_data(&reopened, id, "other.txt").as_deref(), Some(&b"other"[..]));
}

#[test]
fn refuses_when_history_still_uses_the_attachment() {
    let (mut db, id) = vault_with_attachments();
    db.entry_mut(id)
        .expect("entry")
        .track_changes()
        .edit(|e| e.set_protected(fields::PASSWORD, "Test123!"));

    let result = vault::remove_attachment(&mut db, id, "hello.txt");

    assert!(matches!(result, Err(VaultError::AttachmentInUse)), "got {result:?}");
    assert_eq!(attachment_data(&db, id, "hello.txt").as_deref(), Some(&b"hello"[..]));
    let entry = db.entry(id).expect("entry");
    let old_version = entry.historical(0).expect("history version");
    assert_eq!(
        old_version.attachment_by_name("hello.txt").expect("history attachment").data.get().as_slice(),
        b"hello"
    );

    let reopened = save_and_reopen(&mut db, "refuses_history");
    assert_eq!(attachment_data(&reopened, id, "hello.txt").as_deref(), Some(&b"hello"[..]));
}

/// In the KeePassXC fixture, "Example Login" has history that shares `hello.txt`, and keepass
/// hasn't rebuilt which entries use each attachment after opening the file.
#[test]
fn refuses_for_shared_attachment_in_keepassxc_vault() {
    let bytes = std::fs::read(FIXTURE).expect("read KeePassXC fixture");
    let mut db = vault::open(&mut &bytes[..], PASSWORD).expect("open KeePassXC fixture");
    let id = db
        .iter_all_entries()
        .find(|e| e.get_title() == Some("Example Login"))
        .expect("Example Login")
        .id();

    let result = vault::remove_attachment(&mut db, id, "hello.txt");

    assert!(matches!(result, Err(VaultError::AttachmentInUse)), "got {result:?}");
    assert!(attachment_data(&db, id, "hello.txt").is_some());
}

#[test]
fn unknown_entry_or_name_is_not_found() {
    let (mut db, id) = vault_with_attachments();

    let missing_name = vault::remove_attachment(&mut db, id, "missing.txt");
    assert!(matches!(missing_name, Err(VaultError::AttachmentNotFound)), "got {missing_name:?}");

    let missing_entry = vault::remove_attachment(&mut db, EntryId::new(), "hello.txt");
    assert!(matches!(missing_entry, Err(VaultError::AttachmentNotFound)), "got {missing_entry:?}");
    assert_eq!(db.num_attachments(), 2);
}
