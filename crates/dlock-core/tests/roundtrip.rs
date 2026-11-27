//! KDBX round-trip tests: saving and reopening a vault must not lose any data.
//! All data here is fake.

mod common;

use std::collections::BTreeSet;

use common::{fast_kdf, PASSWORD};
use dlock_core::vault::{self, KdfParams, VaultError};
use dlock_core::vault_file;
use keepass::config::{CompressionConfig, DatabaseVersion, InnerCipherConfig, KdfConfig, OuterCipherConfig};
use keepass::db::{fields, CustomDataItem, CustomDataValue, EntryId, Times, Value};
use keepass::{Database, DatabaseKey};

const OTP_URI: &str = "otpauth://totp/Example:test@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-fixtures/keepassxc-sample.kdbx");

fn save_to_bytes(db: &mut Database) -> Vec<u8> {
    let mut bytes = Vec::new();
    vault::save(db, &mut bytes, PASSWORD).expect("save vault");
    bytes
}

fn reopen(bytes: &[u8]) -> Database {
    vault::open(&mut &bytes[..], PASSWORD).expect("reopen vault")
}

fn decrypted_xml(bytes: &[u8]) -> Vec<u8> {
    Database::get_xml(&mut &bytes[..], DatabaseKey::new().with_password(PASSWORD)).expect("read XML")
}

/// keepass tracks which entries use each attachment in memory only. It doesn't rebuild that after
/// opening a file or record history versions in it, so rebuild it before comparing two databases.
/// Asserts no attachment is dropped (none should be unused).
fn with_rebuilt_attachment_refs(mut db: Database) -> Database {
    assert_eq!(db.remove_unused_attachments(), 0, "an attachment was unused");
    db
}

/// A vault using every kind of data DLOCK relies on. Returns the vault and the "Example Login" entry id.
fn rich_database(kdf: &KdfParams) -> (Database, EntryId) {
    let mut db = vault::new_database(kdf);
    db.meta.database_name = Some("DLOCK test vault".to_string());

    let login_id = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected(fields::TITLE, "Example Login");
            e.set_unprotected(fields::USERNAME, "test@example.com");
            e.set_protected(fields::PASSWORD, "Test123!");
            e.set_unprotected(fields::URL, "https://example.com");
            e.set_unprotected(fields::NOTES, "First line\nSecond line — Café ✓");
            e.set_unprotected(fields::OTP, OTP_URI);
            e.set_protected("Security question", "fake answer");
            e.tags = vec!["work".to_string(), "test".to_string()];
            e.times.expires = Some(true);
            e.times.expiry = Times::now();
            e.custom_data.insert(
                "dlock-test".to_string(),
                CustomDataItem {
                    // Not valid base64; see base64_like_custom_data_is_unchanged_on_disk.
                    value: Some(CustomDataValue::String("fake value!".to_string())),
                    last_modification_time: Some(Times::now()),
                },
            );
            e.add_attachment("hello.txt", Value::unprotected(b"hello".to_vec()));
        })
        .id();

    // Changing the password with change tracking stores the old version in the entry's history.
    db.entry_mut(login_id)
        .expect("login entry")
        .track_changes()
        .edit(|e| e.set_protected(fields::PASSWORD, "Test456!"));

    db.root_mut()
        .add_group()
        .edit(|g| g.name = "Wi-Fi".to_string())
        .add_entry()
        .edit(|e| {
            e.set_unprotected(fields::TITLE, "TestNetwork");
            e.set_protected(fields::PASSWORD, "Test123!");
        });

    let bin_id = db.root_mut().add_group().edit(|g| g.name = "Recycle Bin".to_string()).id();
    db.meta.recyclebin_uuid = Some(bin_id.uuid());
    let deleted_id = db
        .root_mut()
        .add_entry()
        .edit(|e| e.set_unprotected(fields::TITLE, "Delete me"))
        .id();
    db.entry_mut(deleted_id)
        .expect("entry to delete")
        .move_to(bin_id)
        .expect("move to recycle bin");

    db.deleted_objects.insert(EntryId::new().uuid(), Some(Times::now()));

    (db, login_id)
}

/// Every distinct element path in an XML document, e.g. "KeePassFile/Root/Group/Entry/History".
/// Empty elements without attributes (`<Notes/>`) are skipped: they hold no data, and keepass
/// omits them instead of writing them empty.
fn element_paths(xml: &[u8]) -> BTreeSet<String> {
    let text = String::from_utf8_lossy(xml);
    let mut stack: Vec<&str> = Vec::new();
    let mut paths = BTreeSet::new();

    for tag in text.split('<').skip(1) {
        let tag = &tag[..tag.find('>').unwrap_or(tag.len())];
        if tag.starts_with('?') || tag.starts_with('!') {
            continue;
        }
        if tag.starts_with('/') {
            stack.pop();
            continue;
        }
        let name = tag.split(|c: char| c.is_whitespace() || c == '/').next().unwrap_or_default();
        if tag.ends_with('/') && tag.trim_end_matches('/').trim_end() == name {
            continue;
        }
        stack.push(name);
        paths.insert(stack.join("/"));
        if tag.ends_with('/') {
            stack.pop();
        }
    }
    paths
}

#[test]
fn new_vault_is_kdbx41_argon2id_aes256() {
    let mut db = vault::new_database(&fast_kdf());

    assert_eq!(db.config.version, DatabaseVersion::KDB4(1));
    assert_eq!(db.config.outer_cipher_config, OuterCipherConfig::AES256);
    assert_eq!(db.config.inner_cipher_config, InnerCipherConfig::ChaCha20);
    assert_eq!(db.config.compression_config, CompressionConfig::GZip);
    assert_eq!(
        db.config.kdf_config,
        KdfConfig::Argon2id {
            iterations: 1,
            memory: 1024 * 1024,
            parallelism: 1,
            version: argon2::Version::Version13,
        }
    );
    assert_eq!(db.meta.recyclebin_enabled, Some(true));

    let reopened = reopen(&save_to_bytes(&mut db));
    assert_eq!(reopened.config, db.config);
}

#[test]
fn rich_vault_round_trips_without_loss() {
    let (mut db, login_id) = rich_database(&fast_kdf());
    let bytes = save_to_bytes(&mut db);
    let db = with_rebuilt_attachment_refs(db);

    let mut reopened = with_rebuilt_attachment_refs(reopen(&bytes));
    assert_eq!(reopened, db);

    // Spot checks, so a failure points at the broken feature.
    let login = reopened.entry(login_id).expect("login entry");
    assert_eq!(login.get(fields::PASSWORD), Some("Test456!"));
    assert_eq!(
        login.historical(0).expect("history entry").get(fields::PASSWORD),
        Some("Test123!")
    );
    assert_eq!(login.get(fields::OTP), Some(OTP_URI));
    assert_eq!(login.get(fields::NOTES), Some("First line\nSecond line — Café ✓"));
    assert!(login.fields["Security question"].is_protected());
    assert_eq!(login.tags, vec!["work", "test"]);
    assert_eq!(
        login.attachment_by_name("hello.txt").expect("attachment").data.get().as_slice(),
        b"hello"
    );
    let bin = reopened.recycle_bin().expect("recycle bin");
    assert!(bin.entry_by_name("Delete me").is_some());
    assert_eq!(reopened.deleted_objects.len(), 1);

    // Saving a reopened vault again must also be lossless.
    let reopened_twice = with_rebuilt_attachment_refs(reopen(&save_to_bytes(&mut reopened)));
    assert_eq!(reopened_twice, db);
}

/// KDBX stores custom data as text. keepass reads text that happens to be valid base64 as binary
/// and base64-encodes it again on save, so the text in the file must come out unchanged.
#[test]
fn base64_like_custom_data_is_unchanged_on_disk() {
    let mut db = vault::new_database(&fast_kdf());
    db.root_mut().add_entry().edit(|e| {
        e.custom_data.insert(
            "dlock-test".to_string(),
            CustomDataItem {
                value: Some(CustomDataValue::String("fake".to_string())),
                last_modification_time: None,
            },
        );
    });

    let mut reopened = reopen(&save_to_bytes(&mut db));
    let resaved_xml = String::from_utf8(decrypted_xml(&save_to_bytes(&mut reopened))).expect("UTF-8 XML");
    assert!(resaved_xml.contains("<Key>dlock-test</Key><Value>fake</Value>"), "{resaved_xml}");
}

#[test]
fn wrong_password_is_rejected() {
    let mut db = vault::new_database(&fast_kdf());
    let bytes = save_to_bytes(&mut db);

    let result = vault::open(&mut &bytes[..], "wrong password");
    assert!(matches!(result, Err(VaultError::WrongPassword)), "got {result:?}");
}

#[test]
fn empty_password_is_rejected() {
    let mut db = vault::new_database(&fast_kdf());
    assert!(matches!(
        vault::save(&mut db, &mut Vec::new(), ""),
        Err(VaultError::EmptyPassword)
    ));

    let bytes = save_to_bytes(&mut db);
    assert!(matches!(
        vault::open(&mut &bytes[..], ""),
        Err(VaultError::EmptyPassword)
    ));
}

#[test]
fn measure_unlock_times_at_least_one_run() {
    let time = vault::measure_unlock(&fast_kdf(), 0).expect("measure unlock");
    assert!(time > std::time::Duration::ZERO);
}

/// Fails if the KeePassXC fixture is missing what test-fixtures/README.md describes,
/// so an incomplete fixture can't make the round-trip test pass trivially.
fn assert_fixture_has_readme_contents(db: &Database) {
    let entry = |title: &str| {
        db.iter_all_entries()
            .find(|e| e.get_title() == Some(title))
            .unwrap_or_else(|| panic!("fixture has no entry \"{title}\" (see test-fixtures/README.md)"))
    };

    let login = entry("Example Login");
    assert!(
        login.history.as_ref().is_some_and(|h| !h.get_entries().is_empty()),
        "Example Login has no history (change its password once)"
    );
    assert!(login.attachment_by_name("hello.txt").is_some(), "Example Login has no hello.txt attachment");
    assert!(
        login.fields.get("Security question").is_some_and(|v| v.is_protected()),
        "Example Login has no protected \"Security question\" attribute"
    );
    assert_eq!(login.times.expires, Some(true), "Example Login doesn't expire");
    assert!(!login.tags.is_empty(), "Example Login has no tags");

    assert!(entry("Example 2FA").get(fields::OTP).is_some(), "Example 2FA has no TOTP");
    assert!(
        db.iter_all_groups().any(|g| g.name == "Wi-Fi" && g.entry_by_name("TestNetwork").is_some()),
        "no Wi-Fi group with a TestNetwork entry"
    );
    assert!(
        db.recycle_bin().is_some_and(|bin| bin.entry_by_name("Delete me").is_some()),
        "\"Delete me\" is not in the Recycle Bin"
    );
}

#[test]
fn keepassxc_fixture_round_trips() {
    let original = std::fs::read(FIXTURE).unwrap_or_else(|err| {
        panic!("cannot read KeePassXC fixture {FIXTURE} ({err}); create it as described in test-fixtures/README.md")
    });

    let mut db = vault::open(&mut &original[..], PASSWORD).expect("open KeePassXC fixture");
    assert_fixture_has_readme_contents(&db);

    let resaved = save_to_bytes(&mut db);
    assert_eq!(reopen(&resaved), db);

    // keepass ignores XML elements it doesn't model, so compare the raw XML structure too.
    let before = element_paths(&decrypted_xml(&original));
    let after = element_paths(&decrypted_xml(&resaved));
    let lost: Vec<&String> = before.difference(&after).collect();
    assert!(lost.is_empty(), "XML elements lost on re-save: {lost:#?}");
}

/// Writes a sample vault and one backup of it for a manual check in KeePassXC (password `Test123!`).
/// Run with: cargo test -p dlock-core -- --ignored write_sample_vault --nocapture
#[test]
#[ignore]
fn write_sample_vault() {
    let (mut db, _) = rich_database(&KdfParams::default());
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("dlock-sample.kdbx");
    for _ in 0..2 {
        vault_file::save(&mut db, &path, PASSWORD, vault_file::DEFAULT_BACKUPS).expect("save sample vault");
    }
    println!("Wrote {}", path.display());
    println!("Wrote {}", vault_file::backup_path(&path, 1).display());
}
