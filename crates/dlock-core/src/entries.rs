//! Vault entries as the UI sees and changes them. Passwords are never part of the views; the UI
//! asks for one with [`entry_password`] only when the user chooses to reveal it. 2FA secrets never
//! leave the vault at all: the UI gets [`OtpInfo`] and the current codes.
//!
//! The change functions only change the vault in memory; save with [`crate::session::Session::edit`].

use keepass::Database;
use keepass::db::{Entry, EntryId, EntryRef, GroupId, Times, Value, fields};
use serde::{Deserialize, Serialize};

use crate::join;
use crate::passkey::{self, PasskeyInfo};
use crate::session::Session;
use crate::totp::{self, OtpCode, OtpInfo, OtpSettings};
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
    /// Whether the entry has 2FA (shown in the Codes view).
    pub has_otp: bool,
    /// Whether the entry is a Wi-Fi network (in the top-level [`WIFI_GROUP`]).
    pub wifi: bool,
}

/// One entry in Recently Deleted (the Recycle Bin).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletedRow {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    /// When the entry was moved to the Recycle Bin: Unix time in milliseconds, `None` if unknown.
    pub deleted: Option<i64>,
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
    /// The entry's 2FA settings (no secret), if it has readable 2FA.
    pub otp: Option<OtpInfo>,
    /// Why the entry's 2FA can't be shown, if its `otp` field is unreadable.
    pub otp_error: Option<String>,
    /// The entry's passkey (site and account only), if it has one.
    pub passkey: Option<PasskeyInfo>,
}

/// One row of the Codes view: the current code, or why there is none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpCodeRow {
    pub id: String,
    pub code: Option<OtpCode>,
    pub error: Option<String>,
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
    pub otp: OtpChange,
}

/// What to do with an entry's 2FA. No `Debug`, so a setup key can't be printed.
#[derive(Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum OtpChange {
    Keep,
    Remove,
    /// A key typed by hand; it gets the standard settings, the entry's title as issuer and its
    /// username as account.
    SetupKey { key: String },
    /// An `otpauth://` link (pasted or read from a QR code), kept with its own names and settings.
    Link { link: String },
}

/// An [`OtpChange`] checked and parsed, ready to apply.
enum OtpUpdate {
    Keep,
    Remove,
    Set(OtpSettings),
}

impl OtpChange {
    fn parse(&self, input: &EntryInput) -> Result<OtpUpdate, VaultError> {
        Ok(match self {
            Self::Keep => OtpUpdate::Keep,
            Self::Remove => OtpUpdate::Remove,
            Self::SetupKey { key } => OtpUpdate::Set(OtpSettings::from_setup_key(key, &input.title, &input.username)?),
            Self::Link { link } => OtpUpdate::Set(OtpSettings::from_otpauth(link)?),
        })
    }
}

impl OtpUpdate {
    /// Whether applying this would change the entry.
    fn changes(&self, entry: &Entry) -> bool {
        match self {
            Self::Keep => false,
            Self::Remove => totp::has_otp(entry),
            Self::Set(settings) => entry.get(fields::OTP) != Some(settings.to_otpauth().as_str()),
        }
    }

    fn apply(&self, entry: &mut Entry) {
        match self {
            Self::Keep => {}
            Self::Remove => totp::remove_entry_otp(entry),
            Self::Set(settings) => totp::set_entry_otp(entry, settings),
        }
    }
}

/// KeePass's built-in trash icon, which KeePassXC gives the Recycle Bin.
const TRASH_ICON: usize = 43;

/// The top-level group that holds Wi-Fi networks (SSID = title, password = password).
pub const WIFI_GROUP: &str = "Wi-Fi";

/// All entries outside the Recycle Bin, in no particular order.
pub fn list_entries(db: &Database) -> Vec<EntrySummary> {
    live_entries(db)
        .map(|entry| EntrySummary {
            id: entry.id().to_string(),
            title: field(&entry, fields::TITLE),
            username: field(&entry, fields::USERNAME),
            url: field(&entry, fields::URL),
            tags: entry.tags.clone(),
            created: entry.times.creation.map(|time| time.and_utc().timestamp_millis()),
            modified: entry.times.last_modification.map(|time| time.and_utc().timestamp_millis()),
            has_otp: totp::has_otp(&entry),
            wifi: join::group_path(db, &entry) == [WIFI_GROUP],
        })
        .collect()
}

/// The details of the entry with this id (as given by [`list_entries`]).
pub fn entry_details(db: &Database, id: &str) -> Result<EntryDetails, VaultError> {
    let entry = find(db, id)?;
    let (otp, otp_error) = match totp::entry_otp(&entry) {
        None => (None, None),
        Some(Ok(settings)) => (Some(settings.info()), None),
        Some(Err(err)) => (None, Some(err.to_string())),
    };
    Ok(EntryDetails {
        id: entry.id().to_string(),
        title: field(&entry, fields::TITLE),
        username: field(&entry, fields::USERNAME),
        url: field(&entry, fields::URL),
        notes: field(&entry, fields::NOTES),
        tags: entry.tags.clone(),
        has_password: entry.get_password().is_some_and(|password| !password.is_empty()),
        otp,
        otp_error,
        passkey: passkey::passkey_info(&entry),
    })
}

/// The current password of the entry with this id (empty if it has none).
pub fn entry_password(db: &Database, id: &str) -> Result<String, VaultError> {
    Ok(field(&find(db, id)?, fields::PASSWORD))
}

/// The entry's 2FA code at `unix_seconds` (see [`totp::unix_now`]).
pub fn otp_code(db: &Database, id: &str, unix_seconds: u64) -> Result<OtpCode, VaultError> {
    let entry = find(db, id)?;
    let settings = totp::entry_otp(&entry).ok_or(VaultError::NoOtp)??;
    Ok(settings.code_at(unix_seconds))
}

/// The codes of every entry with 2FA outside the Recycle Bin, at `unix_seconds`.
pub fn list_otp_codes(db: &Database, unix_seconds: u64) -> Vec<OtpCodeRow> {
    live_entries(db)
        .filter_map(|entry| {
            let result = totp::entry_otp(&entry)?;
            let (code, error) = match result {
                Ok(settings) => (Some(settings.code_at(unix_seconds)), None),
                Err(err) => (None, Some(err.to_string())),
            };
            Some(OtpCodeRow { id: entry.id().to_string(), code, error })
        })
        .collect()
}

/// Adds a new entry to the vault's root group and returns its id. An invalid 2FA key or link is an
/// error, and the vault is left unchanged.
pub fn create_entry(db: &mut Database, input: &EntryInput) -> Result<String, VaultError> {
    let root = db.root().id();
    create_entry_in(db, root, input)
}

/// Adds a new Wi-Fi network (title = network name) to the [`WIFI_GROUP`], creating the group if the
/// vault has none, and returns its id.
pub fn create_wifi_entry(db: &mut Database, input: &EntryInput) -> Result<String, VaultError> {
    // Checked before the group is created, so an invalid 2FA key leaves the vault unchanged.
    input.otp.parse(input)?;
    let group = join::group_for(db, &[WIFI_GROUP.to_string()])?;
    create_entry_in(db, group, input)
}

fn create_entry_in(db: &mut Database, group: GroupId, input: &EntryInput) -> Result<String, VaultError> {
    let otp = input.otp.parse(input)?;
    let mut group = db.group_mut(group).ok_or(VaultError::EntryNotFound)?;
    let mut entry = group.add_entry();
    for (name, text) in input_fields(input) {
        let value = value_for(&entry, name, text);
        entry.set(name, value);
    }
    if input.password.is_none() {
        entry.set_protected(fields::PASSWORD, "");
    }
    entry.tags = input.tags.clone();
    otp.apply(&mut entry);
    Ok(entry.id().to_string())
}

/// Changes an entry's standard fields, tags and 2FA. The previous version goes into the entry's
/// history (as in KeePassXC). Nothing changes, not even the history, if the input matches the
/// entry. Other data (custom fields, attachments, icon) is kept. An invalid 2FA key or link is an
/// error, and the entry is left unchanged.
pub fn update_entry(db: &mut Database, id: &str, input: &EntryInput) -> Result<(), VaultError> {
    let otp = input.otp.parse(input)?;
    let entry = find(db, id)?;
    let entry_id = entry.id();
    let changes: Vec<(&str, Value<String>)> = input_fields(input)
        .into_iter()
        .filter(|(name, text)| entry.get(name).unwrap_or_default() != *text)
        .map(|(name, text)| (name, value_for(&entry, name, text)))
        .collect();
    let tags_changed = entry.tags != input.tags;
    let otp_changed = otp.changes(&entry);
    if changes.is_empty() && !tags_changed && !otp_changed {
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
        if otp_changed {
            otp.apply(entry);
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

/// The entries in Recently Deleted (the Recycle Bin and its sub-groups), in no particular order.
pub fn list_deleted(db: &Database) -> Vec<DeletedRow> {
    let Some(bin) = db.recycle_bin().map(|group| group.id()) else {
        return Vec::new();
    };
    db.iter_all_entries()
        .filter(|entry| is_inside(db, entry, bin))
        .map(|entry| DeletedRow {
            id: entry.id().to_string(),
            title: field(&entry, fields::TITLE),
            username: field(&entry, fields::USERNAME),
            url: field(&entry, fields::URL),
            deleted: entry.times.location_changed.map(|time| time.and_utc().timestamp_millis()),
        })
        .collect()
}

/// Moves an entry out of Recently Deleted, back to the group it was deleted from (or the root group
/// if that group is gone or deleted too). Its edit time is updated as well: sync compares a
/// deletion on another device with the entry's edit time, so the restore wins over an older
/// "delete for good" there.
pub fn restore_entry(db: &mut Database, id: &str) -> Result<(), VaultError> {
    let entry = find(db, id)?;
    let bin = bin_holding(db, &entry)?;
    let target = entry
        .previous_parent()
        .map(|group| group.id())
        .filter(|group| !group_inside(db, *group, bin))
        .unwrap_or_else(|| db.root().id());
    let entry_id = entry.id();

    let mut entry = db.entry_mut(entry_id).ok_or(VaultError::EntryNotFound)?;
    // Can't fail: the target group was just found.
    entry.move_to(target).map_err(|_| VaultError::EntryNotFound)?;
    let now = Times::now();
    entry.times.location_changed = Some(now);
    entry.times.last_modification = Some(now);
    Ok(())
}

/// Deletes an entry in Recently Deleted for good. The deletion is recorded in the vault (KeePass's
/// deleted objects), so sync removes the entry on the other devices too.
pub fn purge_entry(db: &mut Database, id: &str) -> Result<(), VaultError> {
    let entry = find(db, id)?;
    bin_holding(db, &entry)?;
    let entry_id = entry.id();
    remove_for_good(db, &[entry_id]);
    Ok(())
}

/// Deletes every entry in Recently Deleted for good (recorded like [`purge_entry`]) and returns how
/// many there were. The bin's (now empty) sub-groups are left as they are.
pub fn empty_recently_deleted(db: &mut Database) -> usize {
    let Some(bin) = db.recycle_bin().map(|group| group.id()) else {
        return 0;
    };
    let ids: Vec<EntryId> = db
        .iter_all_entries()
        .filter(|entry| is_inside(db, entry, bin))
        .map(|entry| entry.id())
        .collect();
    remove_for_good(db, &ids);
    ids.len()
}

/// Deletes for good (like [`purge_entry`]) the entries in Recently Deleted that were deleted at
/// least `days` days before `now_ms` (Unix milliseconds), and returns how many. `days == 0` keeps
/// everything, and so does an entry whose deletion time the vault doesn't record.
pub fn purge_older_than(db: &mut Database, days: u32, now_ms: i64) -> usize {
    let due = due_for_purge(db, days, now_ms);
    remove_for_good(db, &due);
    due.len()
}

/// [`purge_older_than`] on the session's vault, saved (with backups) only if something was due, so
/// an unlock with nothing to purge doesn't rewrite the vault.
pub fn purge_expired(session: &mut Session, days: u32, now_ms: i64) -> Result<usize, VaultError> {
    if due_for_purge(session.vault()?, days, now_ms).is_empty() {
        return Ok(0);
    }
    session.edit(|db| Ok(purge_older_than(db, days, now_ms)))
}

fn due_for_purge(db: &Database, days: u32, now_ms: i64) -> Vec<EntryId> {
    let Some(bin) = db.recycle_bin().map(|group| group.id()).filter(|_| days > 0) else {
        return Vec::new();
    };
    let keep_ms = i64::from(days) * 24 * 60 * 60 * 1000;
    db.iter_all_entries()
        .filter(|entry| is_inside(db, entry, bin))
        .filter(|entry| {
            entry
                .times
                .location_changed
                .is_some_and(|deleted| deleted.and_utc().timestamp_millis() + keep_ms <= now_ms)
        })
        .map(|entry| entry.id())
        .collect()
}

/// The Recycle Bin, if the entry is inside it; otherwise [`VaultError::NotDeleted`].
fn bin_holding(db: &Database, entry: &EntryRef<'_>) -> Result<GroupId, VaultError> {
    db.recycle_bin()
        .map(|group| group.id())
        .filter(|bin| is_inside(db, entry, *bin))
        .ok_or(VaultError::NotDeleted)
}

fn remove_for_good(db: &mut Database, ids: &[EntryId]) {
    // keepass doesn't rebuild which entries use an attachment when it opens a vault; without this,
    // removing an entry would also delete a file another entry still uses.
    db.remove_unused_attachments();
    for id in ids {
        if let Some(mut entry) = db.entry_mut(*id) {
            // `track_changes().remove()` records the deletion for sync; a plain `remove()` doesn't.
            entry.track_changes().remove();
        }
    }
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

/// Entries outside the Recycle Bin (and its sub-groups), in no particular order.
pub(crate) fn live_entries(db: &Database) -> impl Iterator<Item = EntryRef<'_>> {
    let bin = db.recycle_bin().map(|group| group.id());
    db.iter_all_entries()
        .filter(move |entry| bin.is_none_or(|bin| !is_inside(db, entry, bin)))
}

/// keepass doesn't expose a way to parse an id from text, so entries are compared by their id
/// text; vaults hold at most a few thousand entries, so this stays fast.
pub(crate) fn find<'a>(db: &'a Database, id: &str) -> Result<EntryRef<'a>, VaultError> {
    db.iter_all_entries()
        .find(|entry| entry.id().to_string() == id)
        .ok_or(VaultError::EntryNotFound)
}

fn field(entry: &EntryRef<'_>, name: &str) -> String {
    entry.get(name).unwrap_or_default().to_string()
}

/// Whether the entry is in `group` or in any group nested inside it.
fn is_inside(db: &Database, entry: &EntryRef<'_>, group: GroupId) -> bool {
    group_inside(db, entry.parent().id(), group)
}

/// Whether `start` is `group` or a group nested inside it.
fn group_inside(db: &Database, start: GroupId, group: GroupId) -> bool {
    let mut current = Some(start);
    while let Some(id) = current {
        if id == group {
            return true;
        }
        current = db.group(id).and_then(|g| g.parent().map(|parent| parent.id()));
    }
    false
}
