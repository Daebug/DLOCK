//! Tests for the local security audit (Security section). All data here is fake.

mod common;

use common::{fast_kdf, PASSWORD};
use dlock_core::audit::{audit, AuditRow};
use dlock_core::entries::{create_entry, create_wifi_entry, delete_entry, EntryInput, OtpChange};
use dlock_core::vault;
use keepass::Database;

const STRONG: &str = "correct-Horse-battery-staple-91!";
const OTP_KEY: &str = "JBSWY3DPEHPK3PXP";

fn login(title: &str, password: &str, url: &str, otp: bool) -> EntryInput {
    EntryInput {
        title: title.to_string(),
        username: "test@example.com".to_string(),
        password: Some(password.to_string()),
        url: url.to_string(),
        notes: String::new(),
        tags: Vec::new(),
        otp: if otp { OtpChange::SetupKey { key: OTP_KEY.to_string() } } else { OtpChange::Keep },
    }
}

fn add(db: &mut Database, input: EntryInput) -> String {
    create_entry(db, &input).expect("create")
}

fn row<'a>(rows: &'a [AuditRow], id: &str) -> Option<&'a AuditRow> {
    rows.iter().find(|row| row.id == id)
}

#[test]
fn a_strong_unique_password_with_2fa_has_no_findings() {
    let mut db = vault::new_database(&fast_kdf());
    add(&mut db, login("Bank", STRONG, "https://bank.example.com", true));
    assert!(audit(&db).is_empty());
}

#[test]
fn easy_passwords_are_weak() {
    let mut db = vault::new_database(&fast_kdf());
    let common = add(&mut db, login("A", "password1", "", false));
    let short = add(&mut db, login("B", "Test123!", "", false));
    let strong = add(&mut db, login("C", STRONG, "", false));

    let rows = audit(&db);
    assert!(row(&rows, &common).is_some_and(|row| row.weak));
    assert!(row(&rows, &short).is_some_and(|row| row.weak));
    assert!(row(&rows, &strong).is_none());
}

#[test]
fn a_password_made_from_the_site_name_is_weak() {
    let mut db = vault::new_database(&fast_kdf());
    let id = add(&mut db, login("Mail", "Fabrikamshop2024", "https://www.fabrikamshop.com/login", true));
    let other = add(&mut db, login("Other", "Fabrikamshop2024x", "", false));

    let rows = audit(&db);
    assert!(row(&rows, &id).is_some_and(|row| row.weak), "built from its own website");
    assert!(row(&rows, &other).is_none(), "the same kind of password for another site isn't weak");
}

#[test]
fn reused_passwords_count_the_other_logins() {
    let mut db = vault::new_database(&fast_kdf());
    let ids: Vec<String> = ["One", "Two", "Three"].iter().map(|title| add(&mut db, login(title, STRONG, "", false))).collect();
    let unique = add(&mut db, login("Unique", "another-Unique-pass-phrase-77", "", false));

    let rows = audit(&db);
    for id in &ids {
        assert_eq!(row(&rows, id).expect("listed").reused_with, 2);
        assert!(!row(&rows, id).expect("listed").weak);
    }
    assert!(row(&rows, &unique).is_none());
}

#[test]
fn logins_with_a_website_and_no_2fa_are_listed() {
    let mut db = vault::new_database(&fast_kdf());
    let missing = add(&mut db, login("Shop", STRONG, "https://shop.example.com", false));
    let no_site = add(&mut db, login("Notes", "another-Unique-pass-phrase-77", "  ", false));

    let rows = audit(&db);
    let found = row(&rows, &missing).expect("listed");
    assert!(found.missing_otp && !found.weak && found.reused_with == 0);
    assert!(row(&rows, &no_site).is_none(), "no website: nothing to set 2FA up on");
}

#[test]
fn wifi_networks_are_only_checked_for_weak_passwords() {
    let mut db = vault::new_database(&fast_kdf());
    let login_id = add(&mut db, login("Bank", STRONG, "https://bank.example.com", true));
    let strong_wifi = create_wifi_entry(&mut db, &login("HomeNetwork", STRONG, "", false)).expect("wifi");
    let weak_wifi = create_wifi_entry(&mut db, &login("Guest", "guest123", "https://router.example", false)).expect("wifi");

    let rows = audit(&db);
    assert!(row(&rows, &login_id).is_none(), "sharing a password with a router isn't reuse");
    assert!(row(&rows, &strong_wifi).is_none());
    let weak = row(&rows, &weak_wifi).expect("listed");
    assert!(weak.weak && weak.reused_with == 0 && !weak.missing_otp);
}

#[test]
fn entries_without_a_password_or_in_the_bin_are_skipped() {
    let mut db = vault::new_database(&fast_kdf());
    let empty = add(&mut db, EntryInput { password: None, ..login("Empty", "", "https://example.com", false) });
    let deleted = add(&mut db, login("Deleted", "password1", "https://example.com", false));
    let live = add(&mut db, login("Live", "password1", "https://example.com", false));
    delete_entry(&mut db, &deleted).expect("delete");

    let rows = audit(&db);
    assert!(row(&rows, &empty).is_none());
    assert!(row(&rows, &deleted).is_none());
    assert_eq!(row(&rows, &live).expect("listed").reused_with, 0, "the deleted copy doesn't count");
}

#[test]
fn the_result_never_contains_a_password() {
    let mut db = vault::new_database(&fast_kdf());
    add(&mut db, login("A", "password1", "https://a.example.com", false));
    add(&mut db, login("B", "password1", "https://b.example.com", false));
    add(&mut db, login("C", PASSWORD, "https://c.example.com", false));

    let json = serde_json::to_string(&audit(&db)).expect("json");
    assert!(!json.contains("password1") && !json.contains(PASSWORD));
    assert!(json.contains("\"reusedWith\":1") && json.contains("\"missingOtp\":true"));
}
