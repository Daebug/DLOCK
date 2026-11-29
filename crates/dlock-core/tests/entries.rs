//! Tests for the entry views the UI shows and the entry changes it makes. All data here is fake.

mod common;

use common::{fast_kdf, PASSWORD};
use dlock_core::entries::{
    create_entry, create_wifi_entry, delete_entry, empty_recently_deleted, entry_details, entry_password, list_deleted,
    list_entries, list_otp_codes, otp_code, purge_entry, purge_expired, purge_older_than, restore_entry, update_entry,
    EntryInput, EntrySummary, OtpChange, WIFI_GROUP,
};
use dlock_core::session::Session;
use dlock_core::SecretString;
use dlock_core::totp::{Algorithm, OtpError, OtpSettings};
use dlock_core::vault::{self, VaultError};
use keepass::db::{fields, Entry, EntryRef, Icon, Times, Value};
use keepass::Database;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-fixtures/keepassxc-sample.kdbx");
/// The fixture's "Example Login" URL, as saved in KeePassXC (with a trailing dot).
const FIXTURE_URL: &str = "https://example.com.";

fn open_fixture() -> Database {
    let bytes = std::fs::read(FIXTURE).expect("read KeePassXC fixture");
    vault::open(&mut &bytes[..], PASSWORD).expect("open KeePassXC fixture")
}

fn sorted_titles(entries: &[EntrySummary]) -> Vec<&str> {
    let mut titles: Vec<&str> = entries.iter().map(|entry| entry.title.as_str()).collect();
    titles.sort();
    titles
}

fn summary<'a>(entries: &'a [EntrySummary], title: &str) -> &'a EntrySummary {
    entries
        .iter()
        .find(|entry| entry.title == title)
        .unwrap_or_else(|| panic!("no entry \"{title}\" in the list"))
}

#[test]
fn list_skips_recycle_bin() {
    let entries = list_entries(&open_fixture());
    assert_eq!(sorted_titles(&entries), ["Example 2FA", "Example Login", "TestNetwork"]);
}

#[test]
fn list_shows_summary_fields() {
    let entries = list_entries(&open_fixture());
    let login = summary(&entries, "Example Login");
    assert_eq!(login.username, "test@example.com");
    assert_eq!(login.url, FIXTURE_URL);
    let mut tags = login.tags.clone();
    tags.sort();
    assert_eq!(tags, ["test", "work"]);
}

#[test]
fn details_show_fields_without_password() {
    let db = open_fixture();
    let id = summary(&list_entries(&db), "Example Login").id.clone();

    let details = entry_details(&db, &id).expect("details");
    assert_eq!(details.id, id);
    assert_eq!(details.title, "Example Login");
    assert_eq!(details.username, "test@example.com");
    assert_eq!(details.url, FIXTURE_URL);
    assert!(details.has_password);
}

#[test]
fn details_show_notes() {
    let mut db = vault::new_database(&fast_kdf());
    let notes = "First line
Second line — Café ✓";
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| e.set_unprotected(fields::NOTES, notes))
        .id()
        .to_string();

    assert_eq!(entry_details(&db, &id).expect("details").notes, notes);
}

#[test]
fn password_is_the_current_one() {
    let db = open_fixture();
    let id = summary(&list_entries(&db), "Example Login").id.clone();
    // Test123! is only in the entry's history.
    assert_eq!(entry_password(&db, &id).expect("password"), "Test456!");
}

#[test]
fn entry_without_password() {
    let mut db = vault::new_database(&fast_kdf());
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| e.set_unprotected(fields::TITLE, "No password"))
        .id()
        .to_string();

    assert!(!entry_details(&db, &id).expect("details").has_password);
    assert_eq!(entry_password(&db, &id).expect("password"), "");
}

#[test]
fn unknown_id_is_not_found() {
    let db = open_fixture();
    let id = "00000000-0000-0000-0000-000000000000";
    assert!(matches!(entry_details(&db, id), Err(VaultError::EntryNotFound)));
    assert!(matches!(entry_password(&db, id), Err(VaultError::EntryNotFound)));
}

#[test]
fn new_vault_lists_nothing() {
    assert!(list_entries(&vault::new_database(&fast_kdf())).is_empty());
}

#[test]
fn list_skips_entries_in_groups_inside_recycle_bin() {
    let mut db = vault::new_database(&fast_kdf());
    db.root_mut().add_entry().edit(|e| e.set_unprotected(fields::TITLE, "Kept"));

    let bin_id = db.root_mut().add_group().edit(|g| g.name = "Recycle Bin".to_string()).id();
    db.meta.recyclebin_uuid = Some(bin_id.uuid());
    let mut bin = db.group_mut(bin_id).expect("recycle bin");
    let mut deleted_group = bin.add_group();
    deleted_group.add_entry().edit(|e| e.set_unprotected(fields::TITLE, "Deleted with its group"));

    assert_eq!(sorted_titles(&list_entries(&db)), ["Kept"]);
}

#[test]
fn list_shows_times_as_unix_milliseconds() {
    let mut db = vault::new_database(&fast_kdf());
    db.root_mut().add_entry().edit(|e| {
        e.times.creation = Some(Times::epoch());
        e.times.last_modification = None;
    });

    let entries = list_entries(&db);
    assert_eq!(entries[0].created, Some(0));
    assert_eq!(entries[0].modified, None);
}

#[test]
fn fixture_entries_have_times() {
    for entry in list_entries(&open_fixture()) {
        assert!(entry.created.is_some_and(|ms| ms > 0), "{} has no creation time", entry.title);
        assert!(entry.modified.is_some_and(|ms| ms > 0), "{} has no edit time", entry.title);
    }
}

/// The fixture's "Example 2FA" key (KeePassXC defaults: 6 digits, 30 s, SHA1).
const FIXTURE_OTP_KEY: &str = "JBSWY3DPEHPK3PXP";

#[test]
fn list_marks_entries_with_2fa() {
    let entries = list_entries(&open_fixture());
    assert!(summary(&entries, "Example 2FA").has_otp);
    assert!(!summary(&entries, "Example Login").has_otp);
}

#[test]
fn details_show_2fa_settings_without_secret() {
    let db = open_fixture();
    let id = summary(&list_entries(&db), "Example 2FA").id.clone();

    let details = entry_details(&db, &id).expect("details");
    let otp = details.otp.as_ref().expect("2FA info");
    assert_eq!((otp.algorithm, otp.digits, otp.period), (Algorithm::Sha1, 6, 30));
    assert_eq!(details.otp_error, None);
    assert!(!format!("{details:?}").contains(FIXTURE_OTP_KEY), "details must not hold the secret");

    let login = summary(&list_entries(&db), "Example Login").id.clone();
    let details = entry_details(&db, &login).expect("details");
    assert_eq!((details.otp, details.otp_error), (None, None));
}

#[test]
fn otp_code_matches_the_key() {
    let db = open_fixture();
    let id = summary(&list_entries(&db), "Example 2FA").id.clone();
    let expected = OtpSettings::from_setup_key(FIXTURE_OTP_KEY, "", "").unwrap().code_at(1_000_000);
    assert_eq!(otp_code(&db, &id, 1_000_000).expect("code"), expected);
}

#[test]
fn otp_code_errors() {
    let db = open_fixture();
    let login = summary(&list_entries(&db), "Example Login").id.clone();
    assert!(matches!(otp_code(&db, &login, 0), Err(VaultError::NoOtp)));
    assert!(matches!(
        otp_code(&db, "00000000-0000-0000-0000-000000000000", 0),
        Err(VaultError::EntryNotFound)
    ));

    let mut db = vault::new_database(&fast_kdf());
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| e.set_protected(fields::OTP, "otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP"))
        .id()
        .to_string();
    assert!(matches!(otp_code(&db, &id, 0), Err(VaultError::Otp(OtpError::Unsupported))));
    let details = entry_details(&db, &id).expect("details");
    assert_eq!(details.otp, None);
    assert_eq!(details.otp_error.as_deref(), Some(OtpError::Unsupported.to_string().as_str()));
}

#[test]
fn list_otp_codes_covers_2fa_entries_outside_the_bin() {
    let mut db = open_fixture();
    let readable = summary(&list_entries(&db), "Example 2FA").id.clone();
    let unreadable = db
        .root_mut()
        .add_entry()
        .edit(|e| e.set_protected(fields::OTP, "key=JBSWY3DPEHPK3PXP"))
        .id()
        .to_string();
    let deleted = db
        .root_mut()
        .add_entry()
        .edit(|e| e.set_protected(fields::OTP, "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP"))
        .id()
        .to_string();
    delete_entry(&mut db, &deleted).expect("delete");

    let mut rows = list_otp_codes(&db, 1_000_000);
    rows.sort_by_key(|row| row.id != readable);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].code, Some(otp_code(&db, &readable, 1_000_000).unwrap()));
    assert_eq!(rows[0].error, None);
    assert_eq!(rows[1].id, unreadable);
    assert_eq!(rows[1].code, None);
    assert_eq!(rows[1].error.as_deref(), Some(OtpError::NotOtpauth.to_string().as_str()));
}

fn input(title: &str) -> EntryInput {
    EntryInput {
        title: title.to_string(),
        username: "test@example.com".to_string(),
        password: Some("Test123!".to_string()),
        url: "https://example.com".to_string(),
        notes: "Fake notes".to_string(),
        tags: vec!["work".to_string()],
        otp: OtpChange::Keep,
    }
}

fn with_otp(title: &str, otp: OtpChange) -> EntryInput {
    EntryInput { otp, ..input(title) }
}

fn setup_key(key: &str) -> OtpChange {
    OtpChange::SetupKey { key: key.to_string() }
}

fn link(link: &str) -> OtpChange {
    OtpChange::Link { link: link.to_string() }
}

fn stored_otp(db: &Database, id: &str) -> Option<String> {
    entry(db, id).get(fields::OTP).map(str::to_string)
}

fn entry<'a>(db: &'a Database, id: &str) -> EntryRef<'a> {
    db.iter_all_entries()
        .find(|entry| entry.id().to_string() == id)
        .expect("entry exists")
}

fn history(entry: &Entry) -> &[Entry] {
    entry.history.as_ref().map_or(&[], |history| history.get_entries())
}

fn reopen(db: &mut Database) -> Database {
    let mut bytes = Vec::new();
    vault::save(db, &mut bytes, PASSWORD).expect("save");
    vault::open(&mut &bytes[..], PASSWORD).expect("reopen")
}

#[test]
fn create_entry_sets_fields_in_root_group() {
    let mut db = vault::new_database(&fast_kdf());

    let id = create_entry(&mut db, &input("New Login")).expect("create");

    let details = entry_details(&db, &id).expect("details");
    assert_eq!(details.title, "New Login");
    assert_eq!(details.username, "test@example.com");
    assert_eq!(details.url, "https://example.com");
    assert_eq!(details.notes, "Fake notes");
    assert_eq!(details.tags, ["work"]);
    assert_eq!(entry_password(&db, &id).expect("password"), "Test123!");

    let created = entry(&db, &id);
    assert_eq!(created.parent().id(), db.root().id());
    assert!(created.fields[fields::PASSWORD].is_protected());
    assert!(!created.fields[fields::TITLE].is_protected());
    assert!(history(&created).is_empty());
}

#[test]
fn create_entry_without_password_has_an_empty_one() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &EntryInput { password: None, ..input("No password") }).expect("create");

    assert!(!entry_details(&db, &id).expect("details").has_password);
    assert!(entry(&db, &id).fields[fields::PASSWORD].is_protected());
}

#[test]
fn created_entry_survives_save() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &input("Saved Login")).expect("create");

    let reopened = reopen(&mut db);

    assert_eq!(entry_details(&reopened, &id).expect("details").title, "Saved Login");
    assert_eq!(entry_password(&reopened, &id).expect("password"), "Test123!");
}

#[test]
fn update_changes_fields_and_keeps_the_old_version_in_history() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &input("Old Title")).expect("create");
    let changed = EntryInput {
        title: "New Title".to_string(),
        password: Some("Test456!".to_string()),
        tags: vec!["work".to_string(), "test".to_string()],
        ..input("")
    };

    update_entry(&mut db, &id, &changed).expect("update");

    let details = entry_details(&db, &id).expect("details");
    assert_eq!(details.title, "New Title");
    assert_eq!(details.tags, ["work", "test"]);
    assert_eq!(entry_password(&db, &id).expect("password"), "Test456!");
    let updated = entry(&db, &id);
    assert_eq!(history(&updated).len(), 1);
    assert_eq!(history(&updated)[0].get_title(), Some("Old Title"));
    assert_eq!(history(&updated)[0].get_password(), Some("Test123!"));
    assert!(updated.fields[fields::PASSWORD].is_protected());
}

#[test]
fn update_with_no_password_keeps_the_current_one() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &input("Login")).expect("create");

    update_entry(&mut db, &id, &EntryInput { password: None, ..input("Renamed") }).expect("update");

    assert_eq!(entry_password(&db, &id).expect("password"), "Test123!");
    assert_eq!(entry_details(&db, &id).expect("details").title, "Renamed");
}

#[test]
fn update_that_changes_only_tags_is_recorded() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &input("Login")).expect("create");
    let before = entry(&db, &id).times.last_modification;

    update_entry(&mut db, &id, &EntryInput { tags: vec![], ..input("Login") }).expect("update");

    let updated = entry(&db, &id);
    assert!(updated.tags.is_empty());
    assert_eq!(history(&updated).len(), 1);
    assert!(updated.times.last_modification >= before);
}

#[test]
fn unchanged_update_adds_no_history() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &input("Login")).expect("create");
    let before = entry(&db, &id).times.clone();

    update_entry(&mut db, &id, &input("Login")).expect("update");
    update_entry(&mut db, &id, &EntryInput { password: None, ..input("Login") }).expect("update");

    let unchanged = entry(&db, &id);
    assert!(history(&unchanged).is_empty());
    assert_eq!(unchanged.times, before);
}

#[test]
fn create_with_setup_key_uses_title_and_username() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &with_otp("Example", setup_key("jbsw y3dp ehpk 3pxp"))).expect("create");

    assert_eq!(
        stored_otp(&db, &id).as_deref(),
        Some("otpauth://totp/Example:test%40example.com?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=Example")
    );
    assert!(entry(&db, &id).fields[fields::OTP].is_protected());
    let otp = entry_details(&db, &id).expect("details").otp.expect("2FA");
    assert_eq!((otp.issuer.as_str(), otp.account.as_str()), ("Example", "test@example.com"));
}

#[test]
fn create_with_link_keeps_its_names_and_normalises_it() {
    let mut db = vault::new_database(&fast_kdf());
    let pasted = "otpauth://totp/Site:alice?secret=jbswy3dpehpk3pxp%3D%3D&digits=8&algorithm=sha256";
    let id = create_entry(&mut db, &with_otp("Example", link(pasted))).expect("create");

    assert_eq!(
        stored_otp(&db, &id).as_deref(),
        Some("otpauth://totp/Site:alice?secret=JBSWY3DPEHPK3PXP&period=30&digits=8&issuer=Site&algorithm=SHA256")
    );
}

#[test]
fn invalid_2fa_leaves_the_vault_unchanged() {
    let mut db = vault::new_database(&fast_kdf());
    let result = create_entry(&mut db, &with_otp("Example", setup_key("not base32!")));
    assert!(matches!(result, Err(VaultError::Otp(OtpError::InvalidSecret))));
    assert!(list_entries(&db).is_empty());

    let id = create_entry(&mut db, &input("Example")).expect("create");
    let before = entry(&db, &id).clone();
    let result = update_entry(&mut db, &id, &with_otp("Renamed", link("otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP")));
    assert!(matches!(result, Err(VaultError::Otp(OtpError::Unsupported))));
    assert_eq!(*entry(&db, &id), before);
}

#[test]
fn update_sets_replaces_and_removes_2fa_with_history() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &input("Example")).expect("create");

    update_entry(&mut db, &id, &with_otp("Example", setup_key(FIXTURE_OTP_KEY))).expect("set");
    let first = stored_otp(&db, &id).expect("2FA set");
    assert_eq!(history(&entry(&db, &id)).len(), 1);
    assert_eq!(history(&entry(&db, &id))[0].get(fields::OTP), None);

    update_entry(&mut db, &id, &with_otp("Example", link("otpauth://totp/New:bob?secret=GEZDGNBVGY3TQOJQ"))).expect("replace");
    assert_ne!(stored_otp(&db, &id), Some(first.clone()));
    assert_eq!(history(&entry(&db, &id)).len(), 2);
    // keepass keeps the newest old version first.
    assert_eq!(history(&entry(&db, &id))[0].get(fields::OTP), Some(first.as_str()));

    update_entry(&mut db, &id, &with_otp("Example", OtpChange::Remove)).expect("remove");
    assert_eq!(stored_otp(&db, &id), None);
    assert_eq!(history(&entry(&db, &id)).len(), 3);

    let reopened = reopen(&mut db);
    assert_eq!(entry_details(&reopened, &id).expect("details").otp, None);
}

#[test]
fn same_2fa_or_removing_none_adds_no_history() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &with_otp("Example", setup_key(FIXTURE_OTP_KEY))).expect("create");

    // The same key, typed differently, gives the same stored link.
    update_entry(&mut db, &id, &with_otp("Example", setup_key("jbsw-y3dp-ehpk-3pxp"))).expect("same");
    assert!(history(&entry(&db, &id)).is_empty());

    let plain = create_entry(&mut db, &input("Plain")).expect("create");
    update_entry(&mut db, &plain, &with_otp("Plain", OtpChange::Remove)).expect("remove nothing");
    assert!(history(&entry(&db, &plain)).is_empty());
}

#[test]
fn setting_2fa_removes_keepassxc_legacy_fields() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &input("Example")).expect("create");
    db.entry_mut(entry(&db, &id).id()).expect("entry").edit(|e| {
        e.set_protected("TOTP Seed", "GEZDGNBVGY3TQOJQ");
        e.set_unprotected("TOTP Settings", "30;6");
    });

    update_entry(&mut db, &id, &with_otp("Example", setup_key(FIXTURE_OTP_KEY))).expect("set");

    let updated = entry(&db, &id);
    assert!(!updated.fields.contains_key("TOTP Seed") && !updated.fields.contains_key("TOTP Settings"));
    assert!(totp_matches(&db, &id));
}

#[test]
fn editing_with_keep_leaves_keepassxc_2fa_untouched() {
    let mut db = open_fixture();
    let id = summary(&list_entries(&db), "Example 2FA").id.clone();
    let before = stored_otp(&db, &id);

    update_entry(&mut db, &id, &EntryInput { password: None, ..input("Example 2FA (edited)") }).expect("update");

    assert_eq!(stored_otp(&db, &id), before, "the link KeePassXC wrote is kept exactly");
    assert!(totp_matches(&db, &id));
}

fn totp_matches(db: &Database, id: &str) -> bool {
    let expected = OtpSettings::from_setup_key(FIXTURE_OTP_KEY, "", "").unwrap().code_at(1_000);
    otp_code(db, id, 1_000).is_ok_and(|code| code == expected)
}

#[test]
fn update_unknown_id_is_not_found() {
    let mut db = vault::new_database(&fast_kdf());
    let result = update_entry(&mut db, "00000000-0000-0000-0000-000000000000", &input("Login"));
    assert!(matches!(result, Err(VaultError::EntryNotFound)));
}

#[test]
fn update_keeps_other_data_of_a_keepassxc_entry() {
    let mut db = open_fixture();
    let id = summary(&list_entries(&db), "Example Login").id.clone();
    let history_before = history(&entry(&db, &id)).len();

    let changed = EntryInput {
        title: "Example Login (edited)".to_string(),
        username: "test@example.com".to_string(),
        password: None,
        url: FIXTURE_URL.to_string(),
        notes: String::new(),
        tags: vec!["work".to_string()],
        otp: OtpChange::Keep,
    };
    update_entry(&mut db, &id, &changed).expect("update");
    let reopened = reopen(&mut db);

    let edited = entry(&reopened, &id);
    assert_eq!(edited.get_title(), Some("Example Login (edited)"));
    assert_eq!(edited.get_password(), Some("Test456!"));
    assert_eq!(edited.get("Security question"), Some("fake answer"));
    assert!(edited.fields["Security question"].is_protected());
    assert_eq!(
        edited.attachment_by_name("hello.txt").expect("attachment").data.get().as_slice(),
        b"hello"
    );
    assert_eq!(edited.times.expires, Some(true));
    assert_eq!(history(&edited).len(), history_before + 1);
    assert_eq!(history(&edited)[0].get_title(), Some("Example Login"));
}

#[test]
fn delete_moves_the_entry_to_the_existing_recycle_bin() {
    let mut db = open_fixture();
    let id = summary(&list_entries(&db), "Example Login").id.clone();
    let parent_before = entry(&db, &id).parent().id();
    let bin = db.recycle_bin().expect("fixture has a recycle bin").id();
    let groups_before = db.num_groups();

    delete_entry(&mut db, &id).expect("delete");

    assert_eq!(sorted_titles(&list_entries(&db)), ["Example 2FA", "TestNetwork"]);
    let deleted = entry(&db, &id);
    assert_eq!(deleted.parent().id(), bin);
    assert_eq!(deleted.previous_parent().map(|group| group.id()), Some(parent_before));
    assert!(deleted.times.location_changed.is_some());
    assert_eq!(db.num_groups(), groups_before);

    let reopened = reopen(&mut db);
    assert_eq!(sorted_titles(&list_entries(&reopened)), ["Example 2FA", "TestNetwork"]);
    assert!(reopened.recycle_bin().expect("bin").entry_by_name("Example Login").is_some());
}

#[test]
fn delete_creates_a_recycle_bin_like_keepassxc() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &input("Login")).expect("create");

    delete_entry(&mut db, &id).expect("delete");

    assert!(list_entries(&db).is_empty());
    let reopened = reopen(&mut db);
    let bin = reopened.recycle_bin().expect("recycle bin created");
    assert_eq!(bin.name, "Recycle Bin");
    assert_eq!(bin.parent().map(|group| group.id()), Some(reopened.root().id()));
    assert_eq!(bin.icon(), Some(&Icon::BuiltIn(43)));
    assert_eq!(bin.enable_searching, Some(false));
    assert_eq!(bin.enable_autotype, Some(false));
    assert!(reopened.meta.recyclebin_changed.is_some());
    assert!(bin.entry_by_name("Login").is_some());
}

#[test]
fn deleting_twice_changes_nothing() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &input("Login")).expect("create");
    delete_entry(&mut db, &id).expect("delete");
    let groups = db.num_groups();

    delete_entry(&mut db, &id).expect("delete again");

    assert_eq!(db.num_groups(), groups);
    assert_eq!(entry(&db, &id).parent().id(), db.recycle_bin().expect("bin").id());
}

#[test]
fn delete_refuses_when_the_recycle_bin_is_off() {
    let mut db = vault::new_database(&fast_kdf());
    db.meta.recyclebin_enabled = Some(false);
    let id = create_entry(&mut db, &input("Login")).expect("create");

    assert!(matches!(delete_entry(&mut db, &id), Err(VaultError::RecycleBinDisabled)));
    assert_eq!(sorted_titles(&list_entries(&db)), ["Login"]);
}

#[test]
fn delete_unknown_id_is_not_found() {
    let mut db = vault::new_database(&fast_kdf());
    let result = delete_entry(&mut db, "00000000-0000-0000-0000-000000000000");
    assert!(matches!(result, Err(VaultError::EntryNotFound)));
}

#[test]
fn list_marks_wifi_networks() {
    let entries = list_entries(&open_fixture());
    assert!(summary(&entries, "TestNetwork").wifi);
    assert!(!summary(&entries, "Example Login").wifi);
    assert!(!summary(&entries, "Example 2FA").wifi);
}

#[test]
fn only_the_top_level_wifi_group_counts() {
    let mut db = vault::new_database(&fast_kdf());
    let work = db.root_mut().add_group().edit(|g| g.name = "Work".to_string()).id();
    let mut work = db.group_mut(work).expect("group");
    let mut nested = work.add_group();
    nested.name = WIFI_GROUP.to_string();
    nested.add_entry().edit(|e| e.set_unprotected(fields::TITLE, "Nested"));

    assert!(!list_entries(&db)[0].wifi);
}

#[test]
fn wifi_entries_go_into_one_wifi_group() {
    let mut db = vault::new_database(&fast_kdf());
    let groups = db.num_groups();
    let first = create_wifi_entry(&mut db, &input("HomeNetwork")).expect("create");
    let second = create_wifi_entry(&mut db, &input("OfficeNetwork")).expect("create");

    assert_eq!(db.num_groups(), groups + 1, "one Wi-Fi group created");
    let reopened = reopen(&mut db);
    for id in [&first, &second] {
        let entry = entry(&reopened, id);
        assert_eq!(entry.parent().name, WIFI_GROUP);
        assert_eq!(entry.parent().parent().map(|group| group.id()), Some(reopened.root().id()));
    }
    assert!(list_entries(&reopened).iter().all(|entry| entry.wifi));
}

#[test]
fn wifi_entry_uses_the_existing_wifi_group() {
    let mut db = open_fixture();
    let groups = db.num_groups();
    let id = create_wifi_entry(&mut db, &input("NewNetwork")).expect("create");

    assert_eq!(db.num_groups(), groups);
    assert!(summary(&list_entries(&db), "NewNetwork").wifi);
    assert_eq!(entry(&db, &id).get_password(), Some("Test123!"));
}

#[test]
fn invalid_2fa_creates_no_wifi_group() {
    let mut db = vault::new_database(&fast_kdf());
    let groups = db.num_groups();
    assert!(create_wifi_entry(&mut db, &with_otp("Network", setup_key("not base32!"))).is_err());
    assert_eq!(db.num_groups(), groups);
}

#[test]
fn recently_deleted_lists_the_bin_with_deletion_times() {
    let db = open_fixture();
    let deleted = list_deleted(&db);
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].title, "Delete me");
    assert!(deleted[0].deleted.is_some_and(|ms| ms > 0), "KeePassXC records when it was moved");
}

#[test]
fn recently_deleted_includes_groups_inside_the_bin_and_is_empty_without_a_bin() {
    let mut db = vault::new_database(&fast_kdf());
    assert!(list_deleted(&db).is_empty());

    let bin_id = db.root_mut().add_group().edit(|g| g.name = "Recycle Bin".to_string()).id();
    db.meta.recyclebin_uuid = Some(bin_id.uuid());
    let mut bin = db.group_mut(bin_id).expect("recycle bin");
    let mut deleted_group = bin.add_group();
    deleted_group.add_entry().edit(|e| {
        e.set_unprotected(fields::TITLE, "Deleted with its group");
        e.times.location_changed = None;
    });

    let deleted = list_deleted(&db);
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].title, "Deleted with its group");
    assert_eq!(deleted[0].deleted, None);
}

#[test]
fn restore_puts_the_entry_back_in_its_group() {
    let mut db = open_fixture();
    let id = summary(&list_entries(&db), "TestNetwork").id.clone();
    delete_entry(&mut db, &id).expect("delete");
    db.entry_mut(entry(&db, &id).id()).expect("entry").times.last_modification = Some(Times::epoch());

    restore_entry(&mut db, &id).expect("restore");

    let restored = entry(&db, &id);
    assert_eq!(restored.parent().name, WIFI_GROUP);
    assert_ne!(restored.times.last_modification, Some(Times::epoch()), "edit time updated for sync");
    assert_eq!(restored.times.last_modification, restored.times.location_changed);
    assert!(summary(&list_entries(&db), "TestNetwork").wifi);
    assert!(list_deleted(&db).iter().all(|row| row.id != id));
    assert!(summary(&list_entries(&reopen(&mut db)), "TestNetwork").wifi);
}

#[test]
fn restore_goes_to_the_root_group_when_the_old_group_is_deleted_too() {
    let mut db = vault::new_database(&fast_kdf());
    let group = db.root_mut().add_group().edit(|g| g.name = "Old".to_string()).id();
    let entry_id = db
        .group_mut(group)
        .expect("group")
        .add_entry()
        .edit(|e| e.set_unprotected(fields::TITLE, "Login"))
        .id();
    let id = entry_id.to_string();
    delete_entry(&mut db, &id).expect("delete");
    let bin = db.recycle_bin().expect("bin").id();
    db.group_mut(group).expect("group").move_to(bin).expect("delete the group too");

    restore_entry(&mut db, &id).expect("restore");

    assert_eq!(db.entry(entry_id).expect("entry").parent().id(), db.root().id());
    assert_eq!(sorted_titles(&list_entries(&db)), ["Login"]);
}

#[test]
fn restore_of_a_keepassxc_deletion_leaves_the_bin() {
    let mut db = open_fixture();
    let id = list_deleted(&db)[0].id.clone();

    restore_entry(&mut db, &id).expect("restore");

    assert!(list_deleted(&db).is_empty());
    assert!(list_entries(&db).iter().any(|row| row.id == id && row.title == "Delete me"));
}

#[test]
fn restore_and_purge_refuse_entries_outside_the_bin() {
    let mut db = open_fixture();
    let id = summary(&list_entries(&db), "Example Login").id.clone();
    assert!(matches!(restore_entry(&mut db, &id), Err(VaultError::NotDeleted)));
    assert!(matches!(purge_entry(&mut db, &id), Err(VaultError::NotDeleted)));
    assert!(db.deleted_objects.is_empty());

    let mut empty = vault::new_database(&fast_kdf());
    let id = create_entry(&mut empty, &input("Login")).expect("create");
    assert!(matches!(purge_entry(&mut empty, &id), Err(VaultError::NotDeleted)), "no bin at all");
    let unknown = purge_entry(&mut empty, "00000000-0000-0000-0000-000000000000");
    assert!(matches!(unknown, Err(VaultError::EntryNotFound)));
}

#[test]
fn purge_deletes_for_good_and_records_it_for_sync() {
    let mut db = open_fixture();
    let id = list_deleted(&db)[0].id.clone();
    let uuid = entry(&db, &id).id().uuid();

    purge_entry(&mut db, &id).expect("purge");

    assert!(db.iter_all_entries().all(|entry| entry.id().to_string() != id));
    assert!(list_deleted(&db).is_empty());
    assert!(db.deleted_objects.get(&uuid).is_some_and(|time| time.is_some()));
    let reopened = reopen(&mut db);
    assert!(reopened.deleted_objects.contains_key(&uuid), "the record is saved in the file");
    assert_eq!(sorted_titles(&list_entries(&reopened)), ["Example 2FA", "Example Login", "TestNetwork"]);
}

#[test]
fn purge_keeps_a_file_another_entry_still_uses() {
    let mut db = vault::new_database(&fast_kdf());
    for title in ["Kept", "Deleted"] {
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, title);
            e.add_attachment("hello.txt", Value::unprotected(b"hello".to_vec()));
        });
    }
    let mut db = reopen(&mut db);
    let deleted = summary(&list_entries(&db), "Deleted").id.clone();
    delete_entry(&mut db, &deleted).expect("delete");

    purge_entry(&mut db, &deleted).expect("purge");

    let reopened = reopen(&mut db);
    let kept = reopened.iter_all_entries().find(|e| e.get_title() == Some("Kept")).expect("kept");
    let file = kept.attachment_by_name("hello.txt").expect("file still there");
    assert_eq!(file.data.get().as_slice(), b"hello");
}

#[test]
fn empty_recently_deleted_purges_everything_in_the_bin() {
    let mut db = open_fixture();
    let login = summary(&list_entries(&db), "Example Login").id.clone();
    delete_entry(&mut db, &login).expect("delete");

    assert_eq!(empty_recently_deleted(&mut db), 2);

    assert!(list_deleted(&db).is_empty());
    assert_eq!(db.deleted_objects.len(), 2);
    assert_eq!(sorted_titles(&list_entries(&db)), ["Example 2FA", "TestNetwork"]);
    assert!(db.recycle_bin().is_some(), "the bin itself stays");
    assert_eq!(empty_recently_deleted(&mut db), 0);
    reopen(&mut db);
}

/// 2024-02-01 00:00 UTC in Unix milliseconds: "now" for the purge tests.
const FEB_1_2024_MS: i64 = 1_706_745_600_000;

/// A vault with entries in the Recycle Bin deleted at the given UTC times (`None` = unknown).
fn vault_with_deleted(deleted: &[(&str, Option<&str>)]) -> Database {
    let mut db = vault::new_database(&fast_kdf());
    db.root_mut().add_entry().edit(|e| e.set_unprotected(fields::TITLE, "Live"));
    for (title, time) in deleted {
        let id = create_entry(&mut db, &input(title)).expect("create");
        delete_entry(&mut db, &id).expect("delete");
        let entry_id = entry(&db, &id).id();
        db.entry_mut(entry_id).expect("entry").times.location_changed = time.map(|time| time.parse().expect("time"));
    }
    db
}

fn deleted_titles(db: &Database) -> Vec<String> {
    let mut titles: Vec<String> = list_deleted(db).into_iter().map(|row| row.title).collect();
    titles.sort();
    titles
}

#[test]
fn purge_deletes_entries_kept_for_the_whole_time() {
    let mut db = vault_with_deleted(&[
        ("31 days", Some("2024-01-01T00:00:00")),
        ("30 days", Some("2024-01-02T00:00:00")),
        ("29 days", Some("2024-01-03T00:00:00")),
    ]);

    assert_eq!(purge_older_than(&mut db, 30, FEB_1_2024_MS), 2);

    assert_eq!(deleted_titles(&db), ["29 days"]);
    assert_eq!(db.deleted_objects.len(), 2, "recorded for sync");
    assert_eq!(sorted_titles(&list_entries(&db)), ["Live"]);
}

#[test]
fn purge_keeps_unknown_times_and_never_runs_with_zero_days() {
    let mut db = vault_with_deleted(&[("Unknown", None), ("Old", Some("2020-01-01T00:00:00"))]);

    assert_eq!(purge_older_than(&mut db, 0, FEB_1_2024_MS), 0);
    assert_eq!(deleted_titles(&db), ["Old", "Unknown"]);

    assert_eq!(purge_older_than(&mut db, 1, FEB_1_2024_MS), 1);
    assert_eq!(deleted_titles(&db), ["Unknown"]);
}

#[test]
fn purge_without_a_bin_does_nothing() {
    let mut db = vault::new_database(&fast_kdf());
    create_entry(&mut db, &input("Live")).expect("create");
    assert_eq!(purge_older_than(&mut db, 1, i64::MAX / 2), 0);
    assert_eq!(sorted_titles(&list_entries(&db)), ["Live"]);
}

/// A saved vault with one entry deleted on 2024-01-01.
fn session_with_deleted(test_name: &str) -> (Session, std::path::PathBuf) {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("purge").join(test_name);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("clear test folder");
    }
    std::fs::create_dir_all(&dir).expect("create test folder");
    let path = dir.join("vault.kdbx");
    let mut session = Session::create(&path, SecretString::from(PASSWORD), &fast_kdf()).expect("create vault");
    session
        .edit(|db| {
            let id = create_entry(db, &input("Old"))?;
            delete_entry(db, &id)?;
            let entry_id = db.iter_all_entries().find(|e| e.id().to_string() == id).expect("entry").id();
            db.entry_mut(entry_id).expect("entry").times.location_changed = Some("2024-01-01T00:00:00".parse().expect("time"));
            Ok(())
        })
        .expect("add a deleted entry");
    (session, dir)
}

fn backups(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .expect("list folder")
        .filter(|file| file.as_ref().is_ok_and(|file| file.file_name().to_string_lossy().contains(".bak")))
        .count()
}

#[test]
fn purge_on_unlock_saves_only_when_something_is_due() {
    let (mut session, dir) = session_with_deleted("saves_when_due");
    let backups_before = backups(&dir);

    assert_eq!(purge_expired(&mut session, 60, FEB_1_2024_MS).expect("nothing due"), 0);
    assert_eq!(backups(&dir), backups_before, "vault not rewritten");

    assert_eq!(purge_expired(&mut session, 30, FEB_1_2024_MS).expect("purge"), 1);
    assert_eq!(backups(&dir), backups_before + 1, "saved with a backup");
    let path = dir.join("vault.kdbx");
    session.lock();
    session.unlock(SecretString::from(PASSWORD)).expect("unlock");
    assert!(list_deleted(session.vault().expect("vault")).is_empty(), "the purge was saved");
    assert_eq!(session.path(), path);
}

#[test]
fn purge_on_a_locked_session_is_an_error() {
    let (mut session, _) = session_with_deleted("locked");
    session.lock();
    assert!(matches!(purge_expired(&mut session, 30, FEB_1_2024_MS), Err(VaultError::Locked)));
}
