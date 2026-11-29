//! Tests for the first sync: a phone's own vault joined into the laptop's vault it received. All
//! data here is fake.

mod common;

use common::{fast_kdf, PASSWORD};
use dlock_core::entries::{delete_entry, list_entries};
use dlock_core::join::{apply, preview, JoinError, JoinPreview, JoinStatus};
use dlock_core::merge::merge;
use dlock_core::session::Session;
use dlock_core::vault::{self, VaultError};
use dlock_core::SecretString;
use keepass::db::{fields, Entry, EntryId, GroupId, Value};
use keepass::Database;

const OTP_A: &str = "otpauth://totp/Bank:test%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Bank";
/// The same secret as `OTP_A` under another name, so it gives the same codes.
const OTP_A_RENAMED: &str = "otpauth://totp/My%20Bank?secret=JBSWY3DPEHPK3PXP";
const OTP_B: &str = "otpauth://totp/Shop?secret=GEZDGNBVGY3TQOJQ";

fn new_vault() -> Database {
    vault::new_database(&fast_kdf())
}

/// A vault as a device holds it after opening the file: a save/open round trip.
fn copy(db: &Database) -> Database {
    let mut db = db.clone();
    let mut bytes = Vec::new();
    vault::save(&mut db, &mut bytes, PASSWORD).expect("save");
    vault::open(&mut &bytes[..], PASSWORD).expect("open")
}

/// Adds a login to `group` (the root if `None`) last edited at 2024-01-01 10:00.
fn add(db: &mut Database, group: Option<GroupId>, title: &str, password: &str, otp: Option<&str>) -> EntryId {
    let group = group.unwrap_or_else(|| db.root().id());
    db.group_mut(group)
        .expect("group")
        .add_entry()
        .edit(|entry| {
            entry.set_unprotected(fields::TITLE, title);
            entry.set_unprotected(fields::USERNAME, "test@example.com");
            entry.set_unprotected(fields::URL, format!("https://{}.example.com", title.to_lowercase()));
            entry.set_protected(fields::PASSWORD, password);
            if let Some(otp) = otp {
                entry.set(fields::OTP, Value::protected(otp));
            }
            entry.times.last_modification = Some("2024-01-01T10:00:00".parse().unwrap());
        })
        .id()
}

fn add_group(db: &mut Database, parent: Option<GroupId>, name: &str) -> GroupId {
    let parent = parent.unwrap_or_else(|| db.root().id());
    let mut parent = db.group_mut(parent).expect("group");
    let mut group = parent.add_group();
    group.name = name.to_string();
    group.id()
}

fn status(preview: &JoinPreview, title: &str) -> JoinStatus {
    preview.rows.iter().find(|row| row.title == title).expect("row").status
}

fn titles(db: &Database) -> Vec<String> {
    let mut titles: Vec<String> = list_entries(db).into_iter().map(|entry| entry.title).collect();
    titles.sort();
    titles
}

fn entry(db: &Database, id: EntryId) -> Entry {
    db.entry(id).expect("entry").clone()
}

/// Names of the groups an entry is in, from the top level down.
fn group_names(db: &Database, id: EntryId) -> Vec<String> {
    let mut names = Vec::new();
    let mut group = Some(db.entry(id).expect("entry").parent().id());
    while let Some(current) = group.and_then(|id| db.group(id)) {
        group = current.parent().map(|parent| parent.id());
        if group.is_some() {
            names.push(current.name.clone());
        }
    }
    names.reverse();
    names
}

#[test]
fn join_never_changes_existing_entries() {
    let mut laptop = new_vault();
    let bank = add(&mut laptop, None, "Bank", "Test123!", Some(OTP_A));
    laptop.entry_mut(bank).expect("entry").edit_tracking(|entry| {
        entry.set_protected(fields::PASSWORD, "Test456!");
        entry.times.last_modification = Some("2024-01-02T10:00:00".parse().unwrap());
    });
    let shop = add(&mut laptop, None, "Shop", "Test123!", None);
    let mut laptop = copy(&laptop);
    let before = laptop.clone();

    // Same logins with other passwords and 2FA, a duplicate, and a new one.
    let mut phone = new_vault();
    add(&mut phone, None, "Bank", "Other1!", Some(OTP_B));
    add(&mut phone, None, "Bank", "Test456!", None);
    add(&mut phone, None, "Shop", "Test123!", Some(OTP_B));
    add(&mut phone, None, "New", "Test123!", None);

    apply(&mut laptop, &phone).expect("join");
    for id in [bank, shop] {
        assert_eq!(entry(&laptop, id), entry(&before, id), "existing entry unchanged");
    }
    assert_eq!(titles(&laptop), ["Bank", "Bank", "New", "Shop", "Shop"]);
}

#[test]
fn join_keeps_all_2fa() {
    let mut laptop = new_vault();
    add(&mut laptop, None, "Bank", "Test123!", Some(OTP_A));
    let mut phone = new_vault();
    add(&mut phone, None, "Bank", "Test123!", Some(OTP_B));
    add(&mut phone, None, "Shop", "Test123!", Some(OTP_B));
    add(&mut phone, None, "Mail", "Test123!", Some("otpauth://hotp/Mail?secret=JBSWY3DPEHPK3PXP&counter=1"));

    let done = apply(&mut laptop, &phone).expect("join");
    assert_eq!(status(&done, "Bank"), JoinStatus::Similar);
    let mut otps: Vec<String> =
        laptop.iter_all_entries().filter_map(|entry| entry.get(fields::OTP).map(str::to_string)).collect();
    otps.sort();
    let mut expected: Vec<String> =
        phone.iter_all_entries().filter_map(|entry| entry.get(fields::OTP).map(str::to_string)).collect();
    expected.push(OTP_A.to_string());
    expected.sort();
    assert_eq!(otps, expected, "every 2FA of both vaults, unreadable ones too");
}

#[test]
fn duplicates_are_skipped_only_when_nothing_is_lost() {
    // Both devices imported the same Apple CSV, so they hold equal entries with different UUIDs.
    let mut laptop = new_vault();
    add(&mut laptop, None, "Bank", "Test123!", Some(OTP_A));
    add(&mut laptop, None, "Shop", "Test123!", None);
    add(&mut laptop, None, "Mail", "Test123!", None);
    add(&mut laptop, None, "Wiki", "Test123!", None);
    let mut phone = new_vault();
    let bank = add(&mut phone, None, "Bank", "Test123!", Some(OTP_A_RENAMED));
    phone.entry_mut(bank).expect("entry").set_unprotected(fields::URL, "https://bank.example.com");
    add(&mut phone, None, "Shop", "Test123!", None);
    let mail = add(&mut phone, None, "Mail", "Test123!", None);
    phone.entry_mut(mail).expect("entry").set_protected(fields::NOTES, "Recovery codes are in the safe");
    let wiki = add(&mut phone, None, "Wiki", "Test123!", None);
    phone.entry_mut(wiki).expect("entry").set_unprotected("AndroidApp", "com.example.wiki");

    let done = apply(&mut laptop, &phone).expect("join");
    assert_eq!(status(&done, "Bank"), JoinStatus::Duplicate, "same 2FA codes under another name");
    assert_eq!(status(&done, "Shop"), JoinStatus::Duplicate);
    assert_eq!(status(&done, "Mail"), JoinStatus::Similar, "notes would be lost");
    assert_eq!(status(&done, "Wiki"), JoinStatus::Similar, "app link would be lost");
    assert_eq!(titles(&laptop), ["Bank", "Mail", "Mail", "Shop", "Wiki", "Wiki"]);
}

#[test]
fn a_tag_the_existing_entry_lacks_makes_it_similar() {
    let mut laptop = new_vault();
    add(&mut laptop, None, "Bank", "Test123!", None);
    let mut phone = new_vault();
    let bank = add(&mut phone, None, "Bank", "Test123!", None);
    phone.entry_mut(bank).expect("entry").tags.push("work".to_string());

    assert_eq!(status(&preview(&laptop, &phone).expect("preview"), "Bank"), JoinStatus::Similar);
}

#[test]
fn entries_go_into_groups_of_the_same_name() {
    let mut laptop = new_vault();
    let wifi = add_group(&mut laptop, None, "Wi-Fi");
    let mut phone = new_vault();
    let phone_wifi = add_group(&mut phone, None, "Wi-Fi");
    let home = add(&mut phone, Some(phone_wifi), "Home", "Test123!", None);
    let work = add_group(&mut phone, None, "Work");
    let email = add_group(&mut phone, Some(work), "Email");
    let mail = add(&mut phone, Some(email), "Mail", "Test123!", None);
    let top = add(&mut phone, None, "Top", "Test123!", None);

    let done = apply(&mut laptop, &phone).expect("join");
    assert_eq!(laptop.entry(home).expect("home").parent().id(), wifi, "existing Wi-Fi group reused");
    assert_eq!(group_names(&laptop, mail), ["Work", "Email"], "missing groups created");
    assert_eq!(laptop.entry(top).expect("top").parent().id(), laptop.root().id());
    assert_eq!(done.rows.iter().find(|row| row.title == "Mail").expect("row").group, "Work / Email");
    assert_eq!(laptop.iter_all_groups().filter(|group| group.name == "Wi-Fi").count(), 1);
}

#[test]
fn nothing_goes_into_the_recycle_bin() {
    // This vault's bin is named like a group of the other vault; entries must not land in it.
    let mut laptop = new_vault();
    let old = add(&mut laptop, None, "Old", "Test123!", None);
    delete_entry(&mut laptop, &old.to_string()).expect("delete");
    let bin_name = laptop.recycle_bin().expect("bin").name.clone();
    let mut phone = new_vault();
    let group = add_group(&mut phone, None, &bin_name);
    let id = add(&mut phone, Some(group), "Kept", "Test123!", None);

    apply(&mut laptop, &phone).expect("join");
    assert_eq!(titles(&laptop), ["Kept"], "copied entry is live");
    assert_eq!(group_names(&laptop, id), [bin_name]);
}

#[test]
fn the_other_recycle_bin_is_not_copied() {
    let mut laptop = new_vault();
    let mut phone = new_vault();
    let gone = add(&mut phone, None, "Gone", "Test123!", None);
    delete_entry(&mut phone, &gone.to_string()).expect("delete");
    add(&mut phone, None, "Kept", "Test123!", None);

    let done = apply(&mut laptop, &phone).expect("join");
    assert_eq!(done.rows.len(), 1);
    assert!(laptop.entry(gone).is_none());
    assert_eq!(titles(&laptop), ["Kept"]);
}

#[test]
fn uuid_times_history_and_fields_are_kept() {
    let mut laptop = new_vault();
    let mut phone = new_vault();
    let bank = add(&mut phone, None, "Bank", "Test123!", Some(OTP_A));
    phone.entry_mut(bank).expect("entry").edit_tracking(|entry| {
        entry.set_protected(fields::PASSWORD, "Test456!");
        entry.set_unprotected("AndroidApp", "com.example.bank");
        entry.tags.push("money".to_string());
        entry.times.last_modification = Some("2024-01-02T10:00:00".parse().unwrap());
    });
    let phone = copy(&phone);

    apply(&mut laptop, &phone).expect("join");
    let (copied, source) = (entry(&laptop, bank), entry(&phone, bank));
    assert_eq!(copied.fields, source.fields);
    assert_eq!(copied.tags, source.tags);
    assert_eq!(copied.times, source.times);
    assert_eq!(copied.history, source.history);
    assert_eq!(copied.history.as_ref().map(|history| history.get_entries().len()), Some(1));
}

#[test]
fn the_preview_matches_the_join_and_has_no_secrets() {
    let mut laptop = new_vault();
    add(&mut laptop, None, "Bank", "Test123!", None);
    let mut phone = new_vault();
    let bank = add(&mut phone, None, "Bank", "Secret-Pass-1", Some(OTP_A));
    phone.entry_mut(bank).expect("entry").set_protected(fields::NOTES, "Secret-Note-1");
    add(&mut phone, None, "Shop", "Secret-Pass-2", None);
    let before = laptop.clone();

    let previewed = preview(&laptop, &phone).expect("preview");
    assert_eq!(laptop, before, "preview changes nothing");
    let json = serde_json::to_string(&previewed).expect("json");
    for secret in ["Secret-Pass", "Secret-Note", "JBSWY3DPEHPK3PXP"] {
        assert!(!json.contains(secret), "preview leaks {secret}");
    }
    assert!(previewed.rows.iter().find(|row| row.title == "Bank").expect("row").has_otp);
    assert_eq!(apply(&mut laptop, &phone).expect("join"), previewed);
}

#[test]
fn refusals_change_nothing() {
    let mut laptop = new_vault();
    add(&mut laptop, None, "Bank", "Test123!", None);
    let before = laptop.clone();

    let same = copy(&laptop);
    assert!(matches!(apply(&mut laptop, &same), Err(JoinError::SameVault)));

    let mut attached = new_vault();
    let id = add(&mut attached, None, "Shop", "Test123!", None);
    attached.entry_mut(id).expect("entry").add_attachment("notes.txt", Value::unprotected(b"fake".to_vec()));
    assert!(matches!(apply(&mut laptop, &attached), Err(JoinError::HasAttachments)));

    let mut icon = new_vault();
    let id = add(&mut icon, None, "Shop", "Test123!", None);
    icon.entry_mut(id).expect("entry").set_icon_custom_new(b"fake-png".to_vec());
    assert!(matches!(apply(&mut laptop, &icon), Err(JoinError::HasCustomIcons)));

    let bank = laptop.iter_all_entries().next().expect("entry").id();
    let mut clash = new_vault();
    clash.root_mut().add_entry_with_id(bank).expect("add").set_unprotected(fields::TITLE, "Not the bank");
    assert!(matches!(apply(&mut laptop, &clash), Err(JoinError::IdClash)));

    assert_eq!(laptop, before);
}

#[test]
fn joining_the_same_vault_again_adds_nothing() {
    let mut laptop = new_vault();
    let mut phone = new_vault();
    add(&mut phone, None, "Bank", "Test123!", Some(OTP_A));
    apply(&mut laptop, &phone).expect("join");
    let after_first = laptop.clone();

    let again = apply(&mut laptop, &phone).expect("join again");
    assert!(again.rows.iter().all(|row| row.status == JoinStatus::Duplicate));
    assert_eq!(laptop, after_first);
}

#[test]
fn after_joining_the_devices_sync_with_merge() {
    let mut laptop = new_vault();
    add(&mut laptop, None, "Laptop entry", "Test123!", None);
    let mut laptop = copy(&laptop);
    let mut phone_old = new_vault();
    add(&mut phone_old, None, "Phone entry", "Test123!", Some(OTP_A));

    // The phone receives the laptop's vault, joins its own into it and keeps the result.
    let mut phone = copy(&laptop);
    apply(&mut phone, &phone_old).expect("join");
    let mut phone = copy(&phone);

    let summary = merge(&mut laptop, &phone).expect("laptop merges the phone's vault");
    assert_eq!(summary.added, ["Phone entry"]);
    assert!(merge(&mut phone, &copy(&laptop)).expect("phone merges back").is_empty());
    assert_eq!(titles(&laptop), ["Laptop entry", "Phone entry"]);
}

#[test]
fn joining_through_a_session_saves_with_backups() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("join").join("session");
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("clear test folder");
    }
    std::fs::create_dir_all(&dir).expect("create test folder");
    let path = dir.join("vault.kdbx");
    let mut session = Session::create(&path, SecretString::from(PASSWORD), &fast_kdf()).expect("create");
    let mut phone = new_vault();
    let group = add_group(&mut phone, None, "Wi-Fi");
    let id = add(&mut phone, Some(group), "Home", "Test123!", Some(OTP_A));
    phone.entry_mut(id).expect("entry").edit_tracking(|entry| entry.set_protected(fields::PASSWORD, "Test456!"));
    let phone = copy(&phone);

    // The safe-save re-opens the file and compares it, history versions included.
    session.edit(|db| Ok(apply(db, &phone)?)).expect("join");
    let reopened = dlock_core::vault_file::open(&path, PASSWORD).expect("reopen");
    assert_eq!(entry(&reopened, id).fields, entry(&phone, id).fields);
    assert_eq!(group_names(&reopened, id), ["Wi-Fi"]);
    assert!(dlock_core::vault_file::backup_path(&path, 1).exists());

    let same = copy(session.vault().expect("unlocked"));
    let error = session.edit(|db| Ok(apply(db, &same)?)).expect_err("refused");
    assert!(matches!(error, VaultError::Join(JoinError::SameVault)));
}

#[test]
fn the_phone_takes_the_joined_laptop_vault_and_its_password() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("join").join("replace");
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("clear test folder");
    }
    std::fs::create_dir_all(&dir).expect("create test folder");
    let path = dir.join("vault.kdbx");
    let mut phone = Session::create(&path, SecretString::from("Phone123!"), &fast_kdf()).expect("create");
    phone.edit(|db| Ok(add(db, None, "Phone entry", "Test123!", None))).expect("add");

    let mut laptop = new_vault();
    add(&mut laptop, None, "Laptop entry", "Test123!", None);
    apply(&mut laptop, phone.vault().expect("unlocked")).expect("join");
    phone.replace(laptop, SecretString::from(PASSWORD)).expect("replace");

    assert_eq!(titles(phone.vault().expect("unlocked")), ["Laptop entry", "Phone entry"]);
    assert!(dlock_core::vault_file::open(&path, "Phone123!").is_err(), "old password no longer opens it");
    let reopened = dlock_core::vault_file::open(&path, PASSWORD).expect("laptop password opens it");
    assert_eq!(titles(&reopened), ["Laptop entry", "Phone entry"]);
    assert!(dlock_core::vault_file::backup_path(&path, 1).exists(), "old vault kept as a backup");

    phone.lock();
    assert!(matches!(phone.replace(new_vault(), SecretString::from(PASSWORD)), Err(VaultError::Locked)));
}

/// Writes a vault that went through a join (groups, history, 2FA, a similar entry) for opening in
/// KeePassXC. Run with:
/// cargo test -p dlock-core --test join -- --ignored write_joined_sample_vault --nocapture
#[test]
#[ignore]
fn write_joined_sample_vault() {
    let mut laptop = new_vault();
    add(&mut laptop, None, "Bank", "Test123!", Some(OTP_A));
    let mut phone = new_vault();
    add(&mut phone, None, "Bank", "Other1!", Some(OTP_B));
    let wifi = add_group(&mut phone, None, "Wi-Fi");
    let home = add(&mut phone, Some(wifi), "Home", "Test123!", None);
    phone.entry_mut(home).expect("entry").edit_tracking(|entry| entry.set_protected(fields::PASSWORD, "Test456!"));
    apply(&mut laptop, &copy(&phone)).expect("join");

    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("dlock-joined-sample.kdbx");
    let _ = std::fs::remove_file(&path);
    dlock_core::vault_file::save(&mut laptop, &path, PASSWORD, dlock_core::vault_file::DEFAULT_BACKUPS)
        .expect("save joined sample vault");
    println!("Wrote {}", path.display());
}
