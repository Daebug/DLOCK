//! Tests for the plain CSV export: Apple's columns, read back by DLOCK's own import. All data here is
//! fake.

mod common;

use common::{fast_kdf, PASSWORD};
use dlock_core::entries::{create_entry, create_wifi_entry, delete_entry, list_entries, EntryInput, OtpChange};
use dlock_core::export::{write_csv, HEADER};
use dlock_core::import::{self, Field};
use dlock_core::vault;
use keepass::db::fields;
use keepass::Database;

const OTP_LINK: &str = "otpauth://totp/Bank:test%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Bank";

fn input(title: &str, password: &str, notes: &str, otp: OtpChange) -> EntryInput {
    EntryInput {
        title: title.to_string(),
        username: "test@example.com".to_string(),
        password: Some(password.to_string()),
        url: "https://example.com/login".to_string(),
        notes: notes.to_string(),
        tags: vec!["work".to_string()],
        otp,
    }
}

fn export(db: &Database) -> (Vec<u8>, usize) {
    let mut bytes = Vec::new();
    let count = write_csv(db, &mut bytes).expect("export");
    (bytes, count)
}

/// Every live entry as (title, username, url, password, notes, otp), sorted by title.
fn contents(db: &Database) -> Vec<[String; 6]> {
    let mut rows: Vec<[String; 6]> = db
        .iter_all_entries()
        .filter(|entry| list_entries(db).iter().any(|row| row.id == entry.id().to_string()))
        .map(|entry| {
            let get = |name| entry.get(name).unwrap_or_default().to_string();
            [
                get(fields::TITLE),
                get(fields::USERNAME),
                get(fields::URL),
                get(fields::PASSWORD),
                get(fields::NOTES),
                get(fields::OTP),
            ]
        })
        .collect();
    rows.sort();
    rows
}

fn tricky_vault() -> Database {
    let mut db = vault::new_database(&fast_kdf());
    let otp = OtpChange::Link { link: OTP_LINK.to_string() };
    create_entry(&mut db, &input("Bank, \"Main\"", "Te,st\"123!", "Line one\nLine two, café ✓", otp)).expect("create");
    create_entry(&mut db, &input("Plain", PASSWORD, "", OtpChange::Keep)).expect("create");
    create_entry(&mut db, &EntryInput { password: None, url: String::new(), ..input("Empty", "", "", OtpChange::Keep) })
        .expect("create");
    create_wifi_entry(&mut db, &input("HomeNetwork", "Wifi-Fake-Pass-1", "", OtpChange::Keep)).expect("wifi");
    let deleted = create_entry(&mut db, &input("Deleted", PASSWORD, "", OtpChange::Keep)).expect("create");
    delete_entry(&mut db, &deleted).expect("delete");
    db
}

#[test]
fn the_header_is_apples_and_import_recognises_every_column() {
    let (empty, count) = export(&vault::new_database(&fast_kdf()));
    assert_eq!((empty.as_slice(), count), (&b"Title,URL,Username,Password,Notes,OTPAuth
"[..], 0));

    let (bytes, _) = export(&tricky_vault());

    let csv = import::read_csv(&bytes).expect("read back");
    assert_eq!(
        csv.detect_mapping(),
        [Field::Title, Field::Url, Field::Username, Field::Password, Field::Notes, Field::Otp]
    );
    assert_eq!(HEADER.len(), 6);
}

#[test]
fn exported_entries_import_into_a_new_vault_unchanged() {
    let db = tricky_vault();
    let (bytes, count) = export(&db);
    assert_eq!(count, 4, "live entries only, Wi-Fi included");

    let csv = import::read_csv(&bytes).expect("read back");
    let mut fresh = vault::new_database(&fast_kdf());
    let result = import::apply(&mut fresh, &csv, &csv.detect_mapping()).expect("import");

    assert_eq!(result.imported, 4);
    assert_eq!(result.with_otp, 1);
    assert!(result.unreadable_otp.is_empty());
    assert_eq!(contents(&fresh), contents(&db));
}

#[test]
fn importing_the_export_into_the_same_vault_adds_nothing() {
    let mut db = tricky_vault();
    let (bytes, _) = export(&db);
    let csv = import::read_csv(&bytes).expect("read back");

    let result = import::apply(&mut db, &csv, &csv.detect_mapping()).expect("import");

    assert_eq!(result.imported, 0, "every row is a duplicate of its entry");
}

#[test]
fn the_recycle_bin_is_not_exported() {
    let (bytes, _) = export(&tricky_vault());
    let text = String::from_utf8(bytes).expect("utf-8");
    assert!(!text.contains("Deleted"));
}
