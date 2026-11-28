//! Tests for the entry views the UI shows and the entry changes it makes. All data here is fake.

mod common;

use common::{fast_kdf, PASSWORD};
use dlock_core::entries::{
    create_entry, delete_entry, entry_details, entry_password, list_entries, update_entry, EntryInput,
    EntrySummary,
};
use dlock_core::vault::{self, VaultError};
use keepass::db::{fields, Entry, EntryRef, Icon, Times};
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

fn input(title: &str) -> EntryInput {
    EntryInput {
        title: title.to_string(),
        username: "test@example.com".to_string(),
        password: Some("Test123!".to_string()),
        url: "https://example.com".to_string(),
        notes: "Fake notes".to_string(),
        tags: vec!["work".to_string()],
    }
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

    let id = create_entry(&mut db, &input("New Login"));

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
    let id = create_entry(&mut db, &EntryInput { password: None, ..input("No password") });

    assert!(!entry_details(&db, &id).expect("details").has_password);
    assert!(entry(&db, &id).fields[fields::PASSWORD].is_protected());
}

#[test]
fn created_entry_survives_save() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &input("Saved Login"));

    let reopened = reopen(&mut db);

    assert_eq!(entry_details(&reopened, &id).expect("details").title, "Saved Login");
    assert_eq!(entry_password(&reopened, &id).expect("password"), "Test123!");
}

#[test]
fn update_changes_fields_and_keeps_the_old_version_in_history() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &input("Old Title"));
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
    let id = create_entry(&mut db, &input("Login"));

    update_entry(&mut db, &id, &EntryInput { password: None, ..input("Renamed") }).expect("update");

    assert_eq!(entry_password(&db, &id).expect("password"), "Test123!");
    assert_eq!(entry_details(&db, &id).expect("details").title, "Renamed");
}

#[test]
fn update_that_changes_only_tags_is_recorded() {
    let mut db = vault::new_database(&fast_kdf());
    let id = create_entry(&mut db, &input("Login"));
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
    let id = create_entry(&mut db, &input("Login"));
    let before = entry(&db, &id).times.clone();

    update_entry(&mut db, &id, &input("Login")).expect("update");
    update_entry(&mut db, &id, &EntryInput { password: None, ..input("Login") }).expect("update");

    let unchanged = entry(&db, &id);
    assert!(history(&unchanged).is_empty());
    assert_eq!(unchanged.times, before);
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
    let id = create_entry(&mut db, &input("Login"));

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
    let id = create_entry(&mut db, &input("Login"));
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
    let id = create_entry(&mut db, &input("Login"));

    assert!(matches!(delete_entry(&mut db, &id), Err(VaultError::RecycleBinDisabled)));
    assert_eq!(sorted_titles(&list_entries(&db)), ["Login"]);
}

#[test]
fn delete_unknown_id_is_not_found() {
    let mut db = vault::new_database(&fast_kdf());
    let result = delete_entry(&mut db, "00000000-0000-0000-0000-000000000000");
    assert!(matches!(result, Err(VaultError::EntryNotFound)));
}
