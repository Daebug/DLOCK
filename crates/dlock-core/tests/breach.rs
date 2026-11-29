//! Tests for the leak check's local part (hashing, which prefixes are asked, matching). No network:
//! the API's answers are fake strings. All data here is fake.

mod common;

use common::{fast_kdf, PASSWORD};
use dlock_core::breach::{candidates, check, parse_range, still_current, LeakRow, PREFIX_LEN};
use dlock_core::entries::{create_entry, delete_entry, update_entry, EntryInput, OtpChange};
use dlock_core::vault;
use keepass::Database;

/// SHA-1 of "P@ssw0rd" (from Have I Been Pwned's API documentation).
const P_SSW0RD_SHA1: &str = "21BD12DC183F740EE76F27B78EB39C8AD972A757";

fn login(title: &str, password: &str) -> EntryInput {
    EntryInput {
        title: title.to_string(),
        username: "test@example.com".to_string(),
        password: Some(password.to_string()),
        url: String::new(),
        notes: String::new(),
        tags: Vec::new(),
        otp: OtpChange::Keep,
    }
}

fn vault_with(passwords: &[(&str, &str)]) -> (Database, Vec<String>) {
    let mut db = vault::new_database(&fast_kdf());
    let ids = passwords.iter().map(|(title, password)| create_entry(&mut db, &login(title, password)).expect("create")).collect();
    (db, ids)
}

/// A fake API answer for the prefix: padding, an unrelated hash and, if given, the leaked suffix.
fn answer(leaked_suffix: Option<&str>) -> String {
    let mut body = String::from("0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n");
    if let Some(suffix) = leaked_suffix {
        body.push_str(&format!("{suffix}:52579\r\n"));
    }
    body
}

#[test]
fn only_the_first_five_hex_characters_are_sent_once_per_prefix() {
    let (db, _) = vault_with(&[("A", "P@ssw0rd"), ("B", "P@ssw0rd"), ("C", "Another-Fake-Pass-12")]);
    let mut asked = Vec::new();

    check(&candidates(&db), |prefix| {
        asked.push(prefix.to_string());
        Ok::<_, ()>(answer(None))
    })
    .expect("check");

    assert_eq!(asked.len(), 2, "one request per distinct prefix");
    assert!(asked.contains(&P_SSW0RD_SHA1[..PREFIX_LEN].to_string()));
    assert!(asked.iter().all(|prefix| prefix.len() == PREFIX_LEN && prefix.bytes().all(|b| b.is_ascii_hexdigit())));
}

#[test]
fn a_leaked_password_is_found_with_its_count() {
    let (db, ids) = vault_with(&[("Leaked", "P@ssw0rd"), ("Fine", PASSWORD)]);

    let leaks = check(&candidates(&db), |prefix| {
        let suffix = (prefix == &P_SSW0RD_SHA1[..PREFIX_LEN]).then_some(&P_SSW0RD_SHA1[PREFIX_LEN..]);
        Ok::<_, ()>(answer(suffix))
    })
    .expect("check");

    assert_eq!(still_current(&db, &leaks), [LeakRow { id: ids[0].clone(), count: 52579 }]);
}

#[test]
fn a_failed_request_stops_the_check() {
    let (db, _) = vault_with(&[("A", "P@ssw0rd"), ("B", "Another-Fake-Pass-12")]);
    let mut calls = 0;
    let result = check(&candidates(&db), |_| {
        calls += 1;
        Err::<String, _>("offline")
    });
    assert!(matches!(result, Err("offline")));
    assert_eq!(calls, 1);
}

#[test]
fn changed_or_deleted_entries_drop_out_of_the_results() {
    let (mut db, ids) = vault_with(&[("Changed", "P@ssw0rd"), ("Deleted", "P@ssw0rd"), ("Kept", "P@ssw0rd")]);
    let leaks = check(&candidates(&db), |_| Ok::<_, ()>(answer(Some(&P_SSW0RD_SHA1[PREFIX_LEN..])))).expect("check");
    assert_eq!(still_current(&db, &leaks).len(), 3);

    update_entry(&mut db, &ids[0], &login("Changed", "A-New-Fake-Pass-34")).expect("change password");
    delete_entry(&mut db, &ids[1]).expect("delete");

    assert_eq!(still_current(&db, &leaks), [LeakRow { id: ids[2].clone(), count: 52579 }]);
}

#[test]
fn entries_without_a_password_or_in_the_bin_are_not_checked() {
    let (mut db, ids) = vault_with(&[("Deleted", "P@ssw0rd")]);
    create_entry(&mut db, &EntryInput { password: None, ..login("Empty", "") }).expect("create");
    delete_entry(&mut db, &ids[0]).expect("delete");

    let mut calls = 0;
    check(&candidates(&db), |_| {
        calls += 1;
        Ok::<_, ()>(String::new())
    })
    .expect("check");
    assert_eq!(calls, 0);
}

#[test]
fn range_answers_are_read_leniently() {
    let body = "0018a45c4d1def81644b54ab7f969b88d65:3\r\n\
                00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\n\
                not a line\n\
                ABC:5\n\
                011053FD0102E94D6AE2F8B83D76FAF94F6:x\n\
                012A7CA357541F0AC487871FEEC1891C49C: 7 \n";
    let parsed = parse_range(body);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed.get("0018A45C4D1DEF81644B54AB7F969B88D65"), Some(&3), "lowercase accepted");
    assert_eq!(parsed.get("012A7CA357541F0AC487871FEEC1891C49C"), Some(&7));
    assert!(!parsed.contains_key("00D4F6E8FA6EECAD2A3AA415EEC418D38EC"), "padding ignored");
}
