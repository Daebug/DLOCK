//! Tests for the sync merge: copies of one vault changed on two devices and merged back. All data
//! here is fake.

mod common;

use common::{fast_kdf, PASSWORD};
use dlock_core::entries::{delete_entry, list_deleted, list_entries, purge_entry, restore_entry};
use dlock_core::merge::{merge, MergeError, MergeSummary};
use dlock_core::session::Session;
use dlock_core::vault::{self, VaultError};
use dlock_core::SecretString;
use keepass::db::{fields, Entry, EntryId, Value};
use keepass::Database;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-fixtures/keepassxc-sample.kdbx");
const OTP_A: &str = "otpauth://totp/Bank:test%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Bank";
const OTP_B: &str = "otpauth://totp/Bank:test%40example.com?secret=GEZDGNBVGY3TQOJQ&issuer=Bank";

/// A vault as a device holds it after opening the synced file: a save/open round trip, so both
/// copies share the root group and all UUIDs but nothing in memory.
fn copy(db: &Database) -> Database {
    let mut db = db.clone();
    let mut bytes = Vec::new();
    vault::save(&mut db, &mut bytes, PASSWORD).expect("save");
    vault::open(&mut &bytes[..], PASSWORD).expect("open")
}

/// A vault with one "Bank" entry last edited at 2024-01-01 10:00, with 2FA if `otp` is given.
fn base(otp: Option<&str>) -> (Database, EntryId) {
    let mut db = vault::new_database(&fast_kdf());
    let id = db
        .root_mut()
        .add_entry()
        .edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Bank");
            entry.set_unprotected(fields::USERNAME, "test@example.com");
            entry.set_protected(fields::PASSWORD, "Test123!");
            if let Some(otp) = otp {
                entry.set(fields::OTP, Value::protected(otp));
            }
            at(entry, "2024-01-01T10:00:00");
            entry.times.location_changed = Some("2024-01-01T10:00:00".parse().unwrap());
        })
        .id();
    (db, id)
}

/// Sets the entry's last-edited time (KeePass stores whole seconds in UTC).
fn at(entry: &mut Entry, time: &str) {
    entry.times.last_modification = Some(time.parse().expect("time"));
}

/// Changes a field the way an edit in DLOCK does: old version into history, new time.
fn edit(db: &mut Database, id: EntryId, field: &str, value: Option<&str>, time: &str) {
    db.entry_mut(id).expect("entry").edit_tracking(|entry| {
        match value {
            Some(value) => entry.set(field, Value::protected(value)),
            None => {
                entry.fields.remove(field);
            }
        }
        at(entry, time);
    });
}

fn get(db: &Database, id: EntryId, field: &str) -> Option<String> {
    db.entry(id).expect("entry").get(field).map(str::to_string)
}

/// Every value the field had in the entry's history.
fn history(db: &Database, id: EntryId, field: &str) -> Vec<String> {
    let entry = db.entry(id).expect("entry");
    entry
        .history
        .iter()
        .flat_map(|history| history.get_entries())
        .filter_map(|version| version.get(field).map(str::to_string))
        .collect()
}

/// A new entry created (and placed) at 2024-01-01 10:00, so a move today is clearly newer.
fn add(db: &mut Database, title: &str) -> EntryId {
    db.root_mut()
        .add_entry()
        .edit(|entry| {
            entry.set_unprotected(fields::TITLE, title);
            at(entry, "2024-01-01T10:00:00");
            entry.times.location_changed = Some("2024-01-01T10:00:00".parse().unwrap());
        })
        .id()
}

fn titles(list: &[&str]) -> Vec<String> {
    list.iter().map(|title| title.to_string()).collect()
}

#[test]
fn adds_new_entries_from_the_other_vault() {
    let (laptop, _) = base(None);
    let mut phone = copy(&laptop);
    let mut laptop = copy(&laptop);
    add(&mut laptop, "Laptop entry");
    add(&mut phone, "Phone entry");

    let summary = merge(&mut laptop, &phone).expect("merge");
    assert_eq!(summary.added, titles(&["Phone entry"]));
    let mut names: Vec<String> = list_entries(&laptop).into_iter().map(|entry| entry.title).collect();
    names.sort();
    assert_eq!(names, ["Bank", "Laptop entry", "Phone entry"]);
}

#[test]
fn newest_edit_wins_and_the_other_version_stays_in_history() {
    let (start, id) = base(None);
    let mut laptop = copy(&start);
    let mut phone = copy(&start);
    edit(&mut laptop, id, fields::PASSWORD, Some("Laptop1!"), "2024-01-02T10:00:00");
    edit(&mut phone, id, fields::PASSWORD, Some("Phone1!"), "2024-01-03T10:00:00");

    let summary = merge(&mut laptop, &phone).expect("merge");
    assert_eq!(summary.changed, titles(&["Bank"]));
    assert_eq!(get(&laptop, id, fields::PASSWORD), Some("Phone1!".to_string()));
    let old = history(&laptop, id, fields::PASSWORD);
    assert!(old.contains(&"Laptop1!".to_string()) && old.contains(&"Test123!".to_string()), "{old:?}");

    // The other direction ends with the same current value. (Equal times and contents: keepass
    // leaves the phone's history as it is, and the laptop's version stays in the laptop's history.)
    let mut phone_side = copy(&phone);
    merge(&mut phone_side, &copy(&laptop)).expect("merge back");
    assert_eq!(get(&phone_side, id, fields::PASSWORD), Some("Phone1!".to_string()));
}

#[test]
fn edits_in_the_same_second_keep_both_versions() {
    let (start, id) = base(None);
    let mut laptop = copy(&start);
    let mut phone = copy(&start);
    edit(&mut laptop, id, fields::PASSWORD, Some("Laptop1!"), "2024-01-02T10:00:00");
    edit(&mut phone, id, fields::PASSWORD, Some("Phone1!"), "2024-01-02T10:00:00");

    merge(&mut laptop, &phone).expect("merge");
    assert_eq!(get(&laptop, id, fields::PASSWORD), Some("Laptop1!".to_string()));
    assert!(history(&laptop, id, fields::PASSWORD).contains(&"Phone1!".to_string()));
}

#[test]
fn moving_to_recently_deleted_reaches_the_other_vault() {
    let (start, id) = base(None);
    let mut laptop = copy(&start);
    let mut phone = copy(&start);
    delete_entry(&mut phone, &id.to_string()).expect("delete");

    let summary = merge(&mut laptop, &phone).expect("merge");
    assert_eq!(summary.deleted, titles(&["Bank"]));
    assert!(list_entries(&laptop).is_empty(), "no longer listed");
    assert!(laptop.entry(id).is_some(), "still in the Recycle Bin");
}

#[test]
fn an_edit_on_one_side_survives_a_delete_on_the_other() {
    let (start, id) = base(None);
    let mut laptop = copy(&start);
    let mut phone = copy(&start);
    delete_entry(&mut phone, &id.to_string()).expect("delete");
    edit(&mut laptop, id, fields::PASSWORD, Some("Laptop1!"), "2099-01-01T10:00:00");

    merge(&mut laptop, &phone).expect("merge");
    assert_eq!(get(&laptop, id, fields::PASSWORD), Some("Laptop1!".to_string()), "newer edit kept (in the bin)");
}

#[test]
fn an_entry_deleted_for_good_elsewhere_is_removed_and_reported() {
    let (start, id) = base(None);
    let mut laptop = copy(&start);
    let mut phone = copy(&start);
    phone.entry_mut(id).expect("entry").remove();
    phone.deleted_objects.insert(id.uuid(), Some("2099-01-01T10:00:00".parse().unwrap()));

    let summary = merge(&mut laptop, &phone).expect("merge");
    assert!(laptop.entry(id).is_none());
    assert_eq!(summary.deleted, titles(&["Bank"]));
}

#[test]
fn deleting_for_good_in_dlock_reaches_the_other_vault() {
    let (start, id) = base(None);
    let mut laptop = copy(&start);
    let mut phone = copy(&start);
    delete_entry(&mut phone, &id.to_string()).expect("delete");
    purge_entry(&mut phone, &id.to_string()).expect("purge");

    let summary = merge(&mut laptop, &phone).expect("merge");
    assert!(laptop.entry(id).is_none(), "gone, not only in the bin");
    assert_eq!(summary.deleted, titles(&["Bank"]));

    merge(&mut phone, &laptop).expect("merge back");
    assert!(phone.entry(id).is_none(), "not brought back by the laptop's old copy");
}

#[test]
fn a_restore_wins_over_an_older_delete_for_good() {
    let (start, id) = base(None);
    let mut both = copy(&start);
    delete_entry(&mut both, &id.to_string()).expect("delete");
    let mut laptop = copy(&both);
    let mut phone = copy(&both);
    purge_entry(&mut phone, &id.to_string()).expect("purge");
    phone.deleted_objects.insert(id.uuid(), Some("2024-06-01T10:00:00".parse().unwrap()));
    restore_entry(&mut laptop, &id.to_string()).expect("restore later");

    merge(&mut laptop, &phone).expect("merge");
    assert_eq!(list_entries(&laptop).len(), 1, "kept on the laptop");

    merge(&mut phone, &laptop).expect("merge on the phone");
    assert_eq!(list_entries(&phone).len(), 1, "back on the phone");
    assert!(list_deleted(&phone).is_empty());
}

#[test]
fn deleting_for_good_never_erases_2fa_of_other_entries() {
    let (start, bank) = base(Some(OTP_A));
    let mut laptop = copy(&start);
    let other = add(&mut laptop, "Other");
    let mut phone = copy(&laptop);
    delete_entry(&mut phone, &other.to_string()).expect("delete");
    purge_entry(&mut phone, &other.to_string()).expect("purge");

    merge(&mut laptop, &phone).expect("merge");
    assert!(laptop.entry(other).is_none());
    assert_eq!(get(&laptop, bank, fields::OTP), Some(OTP_A.to_string()));
}

#[test]
fn two_fa_removed_on_the_newer_side_is_kept() {
    let (start, id) = base(Some(OTP_A));
    let mut laptop = copy(&start);
    let mut phone = copy(&start);
    edit(&mut phone, id, fields::OTP, None, "2024-01-03T10:00:00");

    let summary = merge(&mut laptop, &phone).expect("merge");
    assert_eq!(summary.kept_otp, titles(&["Bank"]));
    assert_eq!(get(&laptop, id, fields::OTP), Some(OTP_A.to_string()));
    assert!(laptop.entry(id).unwrap().fields[fields::OTP].is_protected());

    // The phone then takes the 2FA back as the newest edit.
    let summary = merge(&mut phone, &copy(&laptop)).expect("merge back");
    assert_eq!(get(&phone, id, fields::OTP), Some(OTP_A.to_string()));
    assert!(summary.kept_otp.is_empty(), "came as a normal newer edit: {summary:?}");
}

#[test]
fn two_fa_removed_on_this_side_is_kept() {
    let (start, id) = base(Some(OTP_A));
    let mut laptop = copy(&start);
    let phone = copy(&start);
    edit(&mut laptop, id, fields::OTP, None, "2024-01-03T10:00:00");

    let summary = merge(&mut laptop, &phone).expect("merge");
    assert_eq!(summary.kept_otp, titles(&["Bank"]));
    assert_eq!(get(&laptop, id, fields::OTP), Some(OTP_A.to_string()));
}

#[test]
fn changed_2fa_takes_the_newest_and_keeps_the_old_in_history() {
    let (start, id) = base(Some(OTP_A));
    let mut laptop = copy(&start);
    let mut phone = copy(&start);
    edit(&mut phone, id, fields::OTP, Some(OTP_B), "2024-01-03T10:00:00");

    let summary = merge(&mut laptop, &phone).expect("merge");
    assert_eq!(get(&laptop, id, fields::OTP), Some(OTP_B.to_string()));
    assert!(history(&laptop, id, fields::OTP).contains(&OTP_A.to_string()));
    assert!(summary.kept_otp.is_empty());
}

#[test]
fn a_second_merge_changes_nothing() {
    let (start, id) = base(Some(OTP_A));
    let mut laptop = copy(&start);
    let mut phone = copy(&start);
    edit(&mut phone, id, fields::OTP, None, "2024-01-03T10:00:00");
    add(&mut phone, "Phone entry");

    merge(&mut laptop, &phone).expect("merge");
    let after_first = laptop.clone();
    let summary = merge(&mut laptop, &phone).expect("merge again");
    assert_eq!(summary, MergeSummary::default());
    assert!(summary.is_empty());
    assert_eq!(laptop, after_first);
}

#[test]
fn refuses_vaults_that_are_not_copies_of_each_other() {
    let (mut laptop, _) = base(None);
    let (phone, _) = base(None);
    let before = laptop.clone();

    assert!(matches!(merge(&mut laptop, &phone), Err(MergeError::NotSameVault)));
    assert_eq!(laptop, before);
}

#[test]
fn refuses_vaults_with_attachments_and_changes_nothing() {
    let (start, id) = base(None);
    let mut laptop = copy(&start);
    let mut phone = copy(&start);
    phone.entry_mut(id).expect("entry").add_attachment("notes.txt", Value::unprotected(b"fake".to_vec()));
    add(&mut phone, "Phone entry");
    let before = laptop.clone();

    assert!(matches!(merge(&mut laptop, &phone), Err(MergeError::HasAttachments)));
    assert!(matches!(merge(&mut phone, &laptop), Err(MergeError::HasAttachments)));
    assert_eq!(laptop, before);
}

#[test]
fn the_merged_vault_saves_and_reopens_unchanged() {
    let (start, id) = base(Some(OTP_A));
    let mut laptop = copy(&start);
    let mut phone = copy(&start);
    edit(&mut phone, id, fields::PASSWORD, Some("Phone1!"), "2024-01-03T10:00:00");
    add(&mut phone, "Phone entry");

    merge(&mut laptop, &phone).expect("merge");
    assert_eq!(copy(&laptop), laptop);
}

fn open_fixture() -> Database {
    let bytes = std::fs::read(FIXTURE).expect("read KeePassXC fixture");
    vault::open(&mut &bytes[..], PASSWORD).expect("open KeePassXC fixture")
}

#[test]
fn a_keepassxc_vault_with_an_attachment_is_refused() {
    let mut laptop = open_fixture();
    let phone = copy(&laptop);
    assert!(matches!(merge(&mut laptop, &phone), Err(MergeError::HasAttachments)));
}

#[test]
fn a_keepassxc_vault_merges_without_losing_entries() {
    // Without the entry that has the attachment (its history uses it too), the rest can merge.
    let mut fixture = open_fixture();
    let with_attachment: Vec<EntryId> =
        fixture.iter_all_entries().filter(|entry| entry.attachments().next().is_some()).map(|entry| entry.id()).collect();
    for id in with_attachment {
        fixture.entry_mut(id).expect("entry").remove();
    }
    fixture.remove_unused_attachments();
    let mut laptop = copy(&fixture);
    let mut phone = copy(&fixture);
    add(&mut phone, "Phone entry");

    let before = list_entries(&laptop).len();
    merge(&mut laptop, &phone).expect("merge");
    assert_eq!(list_entries(&laptop).len(), before + 1);
    for entry in fixture.iter_all_entries() {
        let merged = laptop.entry(entry.id()).expect("every fixture entry kept");
        assert_eq!(merged.fields, entry.fields);
        assert_eq!(merged.history, entry.history);
    }
}

#[test]
fn two_recycle_bins_become_one() {
    let (mut start, bank) = base(None);
    let old = add(&mut start, "Old");
    let mut laptop = copy(&start);
    let mut phone = copy(&start);
    // Each device deletes a different entry before syncing, so each makes its own Recycle Bin.
    delete_entry(&mut laptop, &old.to_string()).expect("delete on laptop");
    delete_entry(&mut phone, &bank.to_string()).expect("delete on phone");
    assert_ne!(laptop.meta.recyclebin_uuid, phone.meta.recyclebin_uuid);

    let summary = merge(&mut laptop, &phone).expect("merge");
    assert_eq!(summary.deleted, titles(&["Bank"]));
    assert!(list_entries(&laptop).is_empty(), "both deleted entries stay deleted");
    merge(&mut phone, &copy(&laptop)).expect("merge back");
    assert!(list_entries(&phone).is_empty());
    assert_eq!(phone.meta.recyclebin_uuid, laptop.meta.recyclebin_uuid, "same bin on both");
}

#[test]
fn merging_through_a_session_saves_with_backups() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("merge").join("session");
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("clear test folder");
    }
    std::fs::create_dir_all(&dir).expect("create test folder");
    let path = dir.join("vault.kdbx");
    let mut session = Session::create(&path, SecretString::from(PASSWORD), &fast_kdf()).expect("create");
    let mut phone = copy(session.vault().unwrap());
    add(&mut phone, "Phone entry");

    let summary = session.edit(|db| Ok(merge(db, &phone)?)).expect("merge");
    assert_eq!(summary.added, titles(&["Phone entry"]));
    let reopened = dlock_core::vault_file::open(&path, PASSWORD).expect("reopen");
    assert_eq!(list_entries(&reopened).len(), 1);
    assert!(dlock_core::vault_file::backup_path(&path, 1).exists());

    let (unrelated, _) = base(None);
    let error = session.edit(|db| Ok(merge(db, &unrelated)?)).expect_err("refused");
    assert!(matches!(error, VaultError::Merge(MergeError::NotSameVault)));
}

/// Writes a vault that went through a merge (2FA kept, an edit from each side, a deleted entry)
/// for opening in KeePassXC. Run with:
/// cargo test -p dlock-core --test merge -- --ignored write_merged_sample_vault --nocapture
#[test]
#[ignore]
fn write_merged_sample_vault() {
    let (mut start, bank) = base(Some(OTP_A));
    let shop = add(&mut start, "Shop");
    let mut laptop = copy(&start);
    let mut phone = copy(&start);
    edit(&mut phone, bank, fields::OTP, None, "2024-01-03T10:00:00");
    edit(&mut laptop, bank, fields::PASSWORD, Some("Laptop1!"), "2024-01-02T10:00:00");
    delete_entry(&mut phone, &shop.to_string()).expect("delete");
    add(&mut phone, "Phone entry");
    merge(&mut laptop, &phone).expect("merge");

    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("dlock-merged-sample.kdbx");
    let _ = std::fs::remove_file(&path);
    dlock_core::vault_file::save(&mut laptop, &path, PASSWORD, dlock_core::vault_file::DEFAULT_BACKUPS)
        .expect("save merged sample vault");
    println!("Wrote {}", path.display());
}
