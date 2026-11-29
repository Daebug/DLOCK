//! Tests for sharing: the separate share vault, receiving it (add-only) and the one-time link over
//! loopback TCP. All data here is fake.

mod common;

use std::net::TcpListener;
use std::thread;

use common::{fast_kdf, PASSWORD};
use dlock_core::entries::{
    create_entry, create_wifi_entry, delete_entry, list_entries, update_entry, EntryInput, OtpChange, WIFI_GROUP,
};
use dlock_core::join::{self, JoinStatus};
use dlock_core::share::{build_share, open_share, ShareError};
use dlock_core::sync_link::{kind, Link, LinkError};
use dlock_core::vault::{self, VaultError};
use keepass::db::{fields, Value};
use keepass::Database;

const SHARE_PASSWORD: &str = "fake-share-pass-phrase";
const OTP_KEY: &str = "JBSWY3DPEHPK3PXP";
const SECRET: [u8; 32] = [9; 32];

fn login(title: &str, otp: bool) -> EntryInput {
    EntryInput {
        title: title.to_string(),
        username: "test@example.com".to_string(),
        password: Some(PASSWORD.to_string()),
        url: format!("https://{}.example.com", title.to_lowercase()),
        notes: "Fake notes".to_string(),
        tags: vec!["family".to_string()],
        otp: if otp { OtpChange::SetupKey { key: OTP_KEY.to_string() } } else { OtpChange::Keep },
    }
}

/// A sender vault: "Streaming" (2FA, Android app, edited once so it has history), "Bank" (not
/// shared), the Wi-Fi network "HomeNetwork" and a deleted "Old".
fn sender() -> (Database, Vec<String>) {
    let mut db = vault::new_database(&fast_kdf());
    let streaming = create_entry(&mut db, &login("Streaming", true)).expect("create");
    update_entry(&mut db, &streaming, &EntryInput { notes: "Edited".to_string(), ..login("Streaming", true) })
        .expect("edit");
    let id = db.iter_all_entries().find(|e| e.id().to_string() == streaming).expect("entry").id();
    db.entry_mut(id).expect("entry").set("AndroidApp", Value::unprotected("com.example.streaming"));
    create_entry(&mut db, &login("Bank", false)).expect("create");
    let wifi = create_wifi_entry(&mut db, &login("HomeNetwork", false)).expect("wifi");
    let old = create_entry(&mut db, &login("Old", false)).expect("create");
    delete_entry(&mut db, &old).expect("delete");
    (db, vec![streaming, wifi, old])
}

fn titles(db: &Database) -> Vec<String> {
    let mut titles: Vec<String> = list_entries(db).into_iter().map(|row| row.title).collect();
    titles.sort();
    titles
}

#[test]
fn the_share_holds_only_the_chosen_entries_without_history() {
    let (db, ids) = sender();
    let bytes = build_share(&db, &ids[..2], SHARE_PASSWORD, &fast_kdf()).expect("share");

    let share = open_share(&bytes, SHARE_PASSWORD).expect("open with the share password");
    assert_eq!(titles(&share), ["HomeNetwork", "Streaming"]);
    let streaming = share.iter_all_entries().find(|e| e.get_title() == Some("Streaming")).expect("shared");
    assert_ne!(streaming.id().to_string(), ids[0], "a copy with a new ID");
    assert_eq!(streaming.get("AndroidApp"), Some("com.example.streaming"));
    assert_eq!(streaming.get(fields::NOTES), Some("Edited"));
    assert!(streaming.get(fields::OTP).is_some_and(|otp| otp.starts_with("otpauth://")));
    assert_eq!(streaming.tags, ["family"]);
    assert!(streaming.history.as_ref().is_none_or(|history| history.get_entries().is_empty()));
    let network = share.iter_all_entries().find(|e| e.get_title() == Some("HomeNetwork")).expect("shared");
    assert_eq!(network.parent().name, WIFI_GROUP);
}

#[test]
fn the_share_needs_its_own_password() {
    let (db, ids) = sender();
    let bytes = build_share(&db, &ids[..1], SHARE_PASSWORD, &fast_kdf()).expect("share");
    assert!(matches!(open_share(&bytes, PASSWORD), Err(VaultError::WrongPassword)));
    assert!(matches!(open_share(b"not a vault", SHARE_PASSWORD), Err(VaultError::Share(ShareError::NotAVault))));
}

#[test]
fn deleted_unknown_or_no_entries_are_refused() {
    let (db, ids) = sender();
    assert!(matches!(build_share(&db, &ids[2..], SHARE_PASSWORD, &fast_kdf()), Err(VaultError::EntryNotFound)));
    let unknown = ["00000000-0000-0000-0000-000000000000".to_string()];
    assert!(matches!(build_share(&db, &unknown, SHARE_PASSWORD, &fast_kdf()), Err(VaultError::EntryNotFound)));
    assert!(matches!(
        build_share(&db, &[], SHARE_PASSWORD, &fast_kdf()),
        Err(VaultError::Share(ShareError::NothingChosen))
    ));
}

#[test]
fn receiving_only_adds_entries_and_a_second_receive_adds_nothing() {
    let (db, ids) = sender();
    let bytes = build_share(&db, &ids[..2], SHARE_PASSWORD, &fast_kdf()).expect("share");
    let share = open_share(&bytes, SHARE_PASSWORD).expect("open");

    let mut receiver = vault::new_database(&fast_kdf());
    let mine = create_entry(&mut receiver, &login("Mail", true)).expect("create");
    let before = receiver.entry(receiver.iter_all_entries().next().expect("entry").id()).expect("entry").clone();

    let preview = join::preview(&receiver, &share).expect("preview");
    assert!(preview.rows.iter().all(|row| row.status == JoinStatus::New));
    join::apply(&mut receiver, &share).expect("add");

    assert_eq!(titles(&receiver), ["HomeNetwork", "Mail", "Streaming"]);
    let after = receiver.iter_all_entries().find(|e| e.id().to_string() == mine).expect("still there");
    assert_eq!(*after, before, "the receiver's own entry and its 2FA are untouched");
    assert!(list_entries(&receiver).iter().any(|row| row.title == "HomeNetwork" && row.wifi));

    let again = join::apply(&mut receiver, &share).expect("receive again");
    assert!(again.rows.iter().all(|row| row.status == JoinStatus::Duplicate));
    assert_eq!(titles(&receiver).len(), 3);
}

#[test]
fn the_share_travels_over_the_link_in_both_directions() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    // The device showing the QR sends; the scanning device connects and receives.
    let shower = thread::spawn(move || {
        let mut link = Link::share_accept(listener.accept().expect("accept").0, &SECRET).expect("handshake");
        let (asked, _) = link.recv().expect("hello");
        link.send(kind::SHARE, b"fake share file").expect("send");
        (asked, link.recv().expect("done").0)
    });
    let mut link = Link::share_connect(address, &SECRET).expect("connect");
    link.send(kind::HELLO, &[]).expect("hello");
    assert_eq!(link.recv().expect("share"), (kind::SHARE, b"fake share file".to_vec()));
    link.send(kind::DONE, &[]).expect("done");
    assert_eq!(shower.join().expect("shower"), (kind::HELLO, kind::DONE));

    // The device showing the QR receives; the scanning device connects and sends.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    let shower = thread::spawn(move || {
        let mut link = Link::share_accept(listener.accept().expect("accept").0, &SECRET).expect("handshake");
        let received = link.recv().expect("share");
        link.send(kind::DONE, &[]).expect("done");
        received
    });
    let mut link = Link::share_connect(address, &SECRET).expect("connect");
    link.send(kind::SHARE, b"another fake share").expect("send");
    assert_eq!(link.recv().expect("done").0, kind::DONE);
    assert_eq!(shower.join().expect("shower"), (kind::SHARE, b"another fake share".to_vec()));
}

#[test]
fn a_device_without_the_qr_code_cannot_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    let shower = thread::spawn(move || Link::share_accept(listener.accept().expect("accept").0, &SECRET).err());
    let wrong = Link::share_connect(address, &[1; 32]);
    let shower_error = shower.join().expect("shower");
    assert!(matches!(shower_error, Some(LinkError::Noise(_))), "the shower refuses a wrong code");
    assert!(wrong.is_err() || shower_error.is_some());
}

/// Writes `target/tmp/dlock-share-sample.kdbx` (share password `fake-share-pass-phrase`) to open in
/// KeePassXC. Run with:
/// cargo test -p dlock-core --test share -- --ignored write_share_sample_vault --nocapture
#[test]
#[ignore]
fn write_share_sample_vault() {
    let (db, ids) = sender();
    let bytes = build_share(&db, &ids[..2], SHARE_PASSWORD, &fast_kdf()).expect("share");
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("dlock-share-sample.kdbx");
    std::fs::write(&path, bytes).expect("write share sample");
    println!("Wrote {}", path.display());
}
