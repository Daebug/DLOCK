//! Vault entries as the UI sees and changes them. Passwords are never part of the views; the UI
//! asks for one with [`entry_password`] only when the user chooses to reveal it.
//!
//! The change functions only change the vault in memory; save with [`crate::session::Session::edit`].

use keepass::Database;
use keepass::db::{Entry, EntryRef, GroupId, Times, Value, fields};
use serde::{Deserialize, Serialize};

use crate::vault::VaultError;

/// What the entry list shows for one entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntrySummary {
    /// The entry's UUID as text.
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub tags: Vec<String>,
    /// When the entry was created / last edited: Unix time in milliseconds (KeePass stores UTC).
    /// `None` if the vault doesn't record it.
    pub created: Option<i64>,
    pub modified: Option<i64>,
}

/// What the entry details screen shows. Has no password, only whether one is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryDetails {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub has_password: bool,
}

/// What the UI sends to create or change an entry. No `Debug`, so the password can't be printed.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryInput {
    pub title: String,
    pub username: String,
    /// `None` keeps the current password (when editing; a new entry gets an empty one).
    pub password: Option<String>,
    pub url: String,
    pub notes: String,
    pub tags: Vec<String>,
}

/// KeePass's built-in trash icon, which KeePassXC gives the Recycle Bin.
const TRASH_ICON: usize = 43;

/// All entries outside the Recycle Bin, in no particular order.
pub fn list_entries(db: &Database) -> Vec<EntrySummary> {
    let bin = db.recycle_bin().map(|group| group.id());
    db.iter_all_entries()
        .filter(|entry| bin.is_none_or(|bin| !is_inside(db, entry, bin)))
        .map(|entry| EntrySummary {
            id: entry.id().to_string(),
            title: field(&entry, fields::TITLE),
            username: field(&entry, fields::USERNAME),
            url: field(&entry, fields::URL),
            tags: entry.tags.clone(),
            created: entry.times.creation.map(|time| time.and_utc().timestamp_millis()),
            modified: entry.times.last_modification.map(|time| time.and_utc().timestamp_millis()),
        })
        .collect()
}

/// The details of the entry with this id (as given by [`list_entries`]).
pub fn entry_details(db: &Database, id: &str) -> Result<EntryDetails, VaultError> {
    let entry = find(db, id)?;
    Ok(EntryDetails {
        id: entry.id().to_string(),
        title: field(&entry, fields::TITLE),
        username: field(&entry, fields::USERNAME),
        url: field(&entry, fields::URL),
        notes: field(&entry, fields::NOTES),
        tags: entry.tags.clone(),
        has_password: entry.get_password().is_some_and(|password| !password.is_empty()),
    })
}

/// The current password of the entry with this id (empty if it has none).
pub fn entry_password(db: &Database, id: &str) -> Result<String, VaultError> {
    Ok(field(&find(db, id)?, fields::PASSWORD))
}

/// Adds a new entry to the vault's root group and returns its id.
pub fn create_entry(db: &mut Database, input: &EntryInput) -> String {
    let mut root = db.root_mut();
    let mut entry = root.add_entry();
    for (name, text) in input_fields(input) {
        let value = value_for(&entry, name, text);
        entry.set(name, value);
    }
    if input.password.is_none() {
        entry.set_protected(fields::PASSWORD, "");
    }
    entry.tags = input.tags.clone();
    entry.id().to_string()
}

/// Changes an entry's standard fields and tags. The previous version goes into the entry's
/// history (as in KeePassXC). Nothing changes, not even the history, if the input matches the
/// entry. Other data (custom fields, attachments, TOTP, icon) is kept.
pub fn update_entry(db: &mut Database, id: &str, input: &EntryInput) -> Result<(), VaultError> {
    let entry = find(db, id)?;
    let entry_id = entry.id();
    let changes: Vec<(&str, Value<String>)> = input_fields(input)
        .into_iter()
        .filter(|(name, text)| entry.get(name).unwrap_or_default() != *text)
        .map(|(name, text)| (name, value_for(&entry, name, text)))
        .collect();
    let tags_changed = entry.tags != input.tags;
    if changes.is_empty() && !tags_changed {
        return Ok(());
    }

    let mut entry = db.entry_mut(entry_id).ok_or(VaultError::EntryNotFound)?;
    entry.edit_tracking(|entry| {
        for (name, value) in changes {
            entry.set(name, value);
        }
        if tags_changed {
            entry.tags = input.tags.clone();
        }
        entry.times.last_modification = Some(Times::now());
    });
    Ok(())
}

/// Moves an entry to the Recycle Bin ("Recently Deleted"), creating the bin the way KeePassXC does
/// if the vault has none yet. Entries are never deleted for good here.
pub fn delete_entry(db: &mut Database, id: &str) -> Result<(), VaultError> {
    let entry_id = find(db, id)?.id();
    if db.meta.recyclebin_enabled == Some(false) {
        return Err(VaultError::RecycleBinDisabled);
    }
    let bin = match db.recycle_bin() {
        Some(bin) => bin.id(),
        None => create_recycle_bin(db),
    };
    if is_inside(db, &db.entry(entry_id).ok_or(VaultError::EntryNotFound)?, bin) {
        return Ok(());
    }

    let mut entry = db.entry_mut(entry_id).ok_or(VaultError::EntryNotFound)?;
    // Can't fail: the bin group was just found or created.
    entry.move_to(bin).map_err(|_| VaultError::EntryNotFound)?;
    entry.times.location_changed = Some(Times::now());
    Ok(())
}

fn create_recycle_bin(db: &mut Database) -> GroupId {
    let bin = db
        .root_mut()
        .add_group()
        .edit(|group| {
            group.name = "Recycle Bin".to_string();
            group.set_icon_builtin(TRASH_ICON);
            group.enable_searching = Some(false);
            group.enable_autotype = Some(false);
        })
        .id();
    db.meta.recyclebin_uuid = Some(bin.uuid());
    db.meta.recyclebin_changed = Some(Times::now());
    bin
}

/// The standard fields an input sets, as (field name, new text). The password is left out when
/// the input keeps the current one.
fn input_fields(input: &EntryInput) -> Vec<(&'static str, &str)> {
    let mut list = vec![
        (fields::TITLE, input.title.as_str()),
        (fields::USERNAME, input.username.as_str()),
        (fields::URL, input.url.as_str()),
        (fields::NOTES, input.notes.as_str()),
    ];
    if let Some(password) = &input.password {
        list.push((fields::PASSWORD, password.as_str()));
    }
    list
}

/// The new value for a field, keeping its protection setting; new fields are protected only for
/// the password (KeePass's default).
fn value_for(entry: &Entry, name: &str, text: &str) -> Value<String> {
    let protected = entry
        .fields
        .get(name)
        .map_or(name == fields::PASSWORD, |value| value.is_protected());
    if protected {
        Value::protected(text)
    } else {
        Value::unprotected(text)
    }
}

/// keepass doesn't expose a way to parse an id from text, so entries are compared by their id
/// text; vaults hold at most a few thousand entries, so this stays fast.
fn find<'a>(db: &'a Database, id: &str) -> Result<EntryRef<'a>, VaultError> {
    db.iter_all_entries()
        .find(|entry| entry.id().to_string() == id)
        .ok_or(VaultError::EntryNotFound)
}

fn field(entry: &EntryRef<'_>, name: &str) -> String {
    entry.get(name).unwrap_or_default().to_string()
}

/// Whether the entry is in `group` or in any group nested inside it.
fn is_inside(db: &Database, entry: &EntryRef<'_>, group: GroupId) -> bool {
    let mut current = Some(entry.parent().id());
    while let Some(id) = current {
        if id == group {
            return true;
        }
        current = db.group(id).and_then(|g| g.parent().map(|parent| parent.id()));
    }
    false
}
