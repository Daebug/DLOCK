//! First sync of two unrelated vaults (each device started with its own): copies the other vault's
//! entries into this one, so both devices end up with one shared vault that [`crate::merge`] keeps in
//! sync from then on. Entries keep their UUIDs, times and history, so a later merge recognises them.
//!
//! Rules:
//! - this vault's existing entries are never changed;
//! - the other vault's Recycle Bin isn't copied (its whole file is kept as a backup by the app);
//! - an entry is skipped as a duplicate only when nothing would be lost: this vault has the same
//!   login with every field (2FA compared by its codes) and tag of it; the same login with something
//!   different is copied and flagged as similar;
//! - a final check cancels everything if an entry or 2FA didn't arrive or an existing entry changed.
//!
//! The preview has titles, usernames and websites only, never passwords, notes or 2FA secrets.
//! Change only through [`crate::session::Session::edit`], so the result is safely saved with backups.

use std::collections::HashMap;

use keepass::Database;
use keepass::db::{Entry, EntryId, EntryRef, GroupId, Icon, fields};
use serde::Serialize;

use crate::entries::live_entries;
use crate::import::LoginKey;
use crate::totp::{entry_otp, has_otp};

#[derive(Debug, thiserror::Error)]
pub enum JoinError {
    #[error("the vaults are already copies of each other, so they sync without joining")]
    SameVault,

    #[error("a vault has attachments, which sync can't copy yet; nothing was changed")]
    HasAttachments,

    // shortcut: keepass has no public way to copy a custom icon with its ID; DLOCK never makes
    // them, so they're refused until a vault that needs them shows up.
    #[error("an entry has a custom icon, which sync can't copy yet; nothing was changed")]
    HasCustomIcons,

    #[error("an entry with the same ID but different contents is already in this vault; nothing was changed")]
    IdClash,

    #[error("joining would have lost an entry or a 2FA code, so nothing was changed")]
    WouldLoseData,
}

/// What happens to one entry of the other vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum JoinStatus {
    /// Copied into this vault.
    New,
    /// Skipped: this vault already has the same login with everything it holds.
    Duplicate,
    /// Copied, but this vault has the same login with a different password, 2FA or other field;
    /// flagged so the user can tidy up.
    Similar,
}

/// One entry of the other vault. Has no password, notes or 2FA secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinRow {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    /// The group it goes into, e.g. "Wi-Fi" ("" for the top level).
    pub group: String,
    pub has_otp: bool,
    pub status: JoinStatus,
}

/// What a join will do (from [`preview`]) or did (from [`apply`]): the same rows either way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinPreview {
    pub rows: Vec<JoinRow>,
}

/// What joining `other` into `dest` would do, without changing anything.
pub fn preview(dest: &Database, other: &Database) -> Result<JoinPreview, JoinError> {
    let plans = plan(dest, other)?;
    Ok(JoinPreview { rows: plans.into_iter().map(|planned| planned.row).collect() })
}

/// Copies every entry of `other` the preview doesn't mark as a duplicate into `dest`. On any error
/// `dest` is left unchanged.
pub fn apply(dest: &mut Database, other: &Database) -> Result<JoinPreview, JoinError> {
    let plans = plan(dest, other)?;
    let mut joined = dest.clone();
    for planned in plans.iter().filter(|planned| planned.row.status != JoinStatus::Duplicate) {
        let source = other.entry(planned.id).ok_or(JoinError::WouldLoseData)?;
        let group = group_for(&mut joined, &planned.path)?;
        let mut parent = joined.group_mut(group).ok_or(JoinError::WouldLoseData)?;
        let mut entry = parent.add_entry_with_id(planned.id).map_err(|_| JoinError::IdClash)?;
        copy_entry(&mut entry, &source);
        if let Some(Icon::BuiltIn(icon)) = source.icon() {
            entry.set_icon_builtin(*icon);
        }
    }
    if loses_data(&joined, dest, other, &plans) {
        return Err(JoinError::WouldLoseData);
    }
    *dest = joined;
    Ok(JoinPreview { rows: plans.into_iter().map(|planned| planned.row).collect() })
}

/// An entry of `other` with where it goes and what happens to it.
struct Planned {
    id: EntryId,
    /// Group names from the top level down.
    path: Vec<String>,
    row: JoinRow,
}

fn plan(dest: &Database, other: &Database) -> Result<Vec<Planned>, JoinError> {
    if dest.root().id() == other.root().id() {
        return Err(JoinError::SameVault);
    }
    if dest.num_attachments() > 0 || other.num_attachments() > 0 {
        return Err(JoinError::HasAttachments);
    }

    let mut logins: HashMap<LoginKey, Vec<EntryRef<'_>>> = HashMap::new();
    for entry in live_entries(dest) {
        logins.entry(login_key(&entry)).or_default().push(entry);
    }

    let mut plans = Vec::new();
    for entry in live_entries(other) {
        if versions(&entry).any(|version| matches!(version.icon(), Some(Icon::Custom(_)))) {
            return Err(JoinError::HasCustomIcons);
        }
        let status = match dest.entry(entry.id()) {
            // Joined before (e.g. again from a backup): skip it only if nothing would be lost.
            Some(existing) if holds_all_of(&existing, &entry) => JoinStatus::Duplicate,
            Some(_) => return Err(JoinError::IdClash),
            None => match logins.get(&login_key(&entry)) {
                None => JoinStatus::New,
                Some(same_login) if same_login.iter().any(|existing| holds_all_of(existing, &entry)) => {
                    JoinStatus::Duplicate
                }
                Some(_) => JoinStatus::Similar,
            },
        };
        let path = group_path(other, &entry);
        let get = |name| entry.get(name).unwrap_or_default().to_string();
        let row = JoinRow {
            id: entry.id().to_string(),
            title: get(fields::TITLE),
            username: get(fields::USERNAME),
            url: get(fields::URL),
            group: path.join(" / "),
            has_otp: has_otp(&entry),
            status,
        };
        plans.push(Planned { id: entry.id(), path, row });
    }
    plans.sort_by(|a, b| (&a.row.group, &a.row.title, &a.row.id).cmp(&(&b.row.group, &b.row.title, &b.row.id)));
    Ok(plans)
}

fn login_key(entry: &Entry) -> LoginKey {
    let get = |name| entry.get(name).unwrap_or_default();
    LoginKey::new(get(fields::TITLE), get(fields::URL), get(fields::USERNAME))
}

/// Whether `existing` has every non-empty field of `entry` with the same value (2FA by its codes,
/// so a renamed issuer still counts) and all of its tags.
fn holds_all_of(existing: &Entry, entry: &Entry) -> bool {
    let fields_kept = entry.fields.keys().all(|name| {
        let text = entry.get(name).unwrap_or_default();
        if text.trim().is_empty() {
            return true;
        }
        if name == fields::OTP
            && let (Some(Ok(mine)), Some(Ok(theirs))) = (entry_otp(existing), entry_otp(entry))
        {
            return mine.same_codes(&theirs);
        }
        existing.get(name) == Some(text)
    });
    fields_kept && entry.tags.iter().all(|tag| existing.tags.contains(tag))
}

/// The entry and every version in its history.
fn versions(entry: &Entry) -> impl Iterator<Item = &Entry> {
    std::iter::once(entry).chain(entry.history.iter().flat_map(|history| history.get_entries()))
}

/// Names of the groups the entry is in, from the top level down (the root group isn't included).
pub(crate) fn group_path(db: &Database, entry: &EntryRef<'_>) -> Vec<String> {
    let mut path = Vec::new();
    let mut id = entry.parent().id();
    while let Some(group) = db.group(id) {
        let Some(parent) = group.parent() else { break };
        path.push(group.name.clone());
        id = parent.id();
    }
    path.reverse();
    path
}

/// The group at `path` in `db`, creating the missing ones; never inside the Recycle Bin.
pub(crate) fn group_for(db: &mut Database, path: &[String]) -> Result<GroupId, JoinError> {
    let bin = db.recycle_bin().map(|group| group.id());
    let mut current = db.root().id();
    for name in path {
        let parent = db.group(current).ok_or(JoinError::WouldLoseData)?;
        let found = parent
            .group_ids()
            .filter(|id| Some(*id) != bin)
            .find(|id| db.group(*id).is_some_and(|group| group.name == *name));
        current = match found {
            Some(id) => id,
            None => {
                let mut parent = db.group_mut(current).ok_or(JoinError::WouldLoseData)?;
                let mut group = parent.add_group();
                group.name = name.clone();
                group.id()
            }
        };
    }
    Ok(current)
}

/// Copies everything keepass lets DLOCK set on an entry (the ID and group are set by the caller,
/// the built-in icon too; attachments and custom icons are refused earlier).
fn copy_entry(to: &mut Entry, from: &Entry) {
    to.fields = from.fields.clone();
    to.autotype = from.autotype.clone();
    to.tags = from.tags.clone();
    to.times = from.times.clone();
    to.custom_data = from.custom_data.clone();
    to.foreground_color = from.foreground_color.clone();
    to.background_color = from.background_color.clone();
    to.override_url = from.override_url.clone();
    to.quality_check = from.quality_check;
    // History versions keep the other vault's group ID in memory (crate-private); the file doesn't
    // store it and the safe-save check ignores it, so it's gone after the next open.
    to.history = from.history.clone();
}

/// Whether an entry of `before` changed or went missing, or a copied entry of `other` didn't arrive
/// with all its fields (2FA included) and history.
fn loses_data(joined: &Database, before: &Database, other: &Database, plans: &[Planned]) -> bool {
    let changed = before
        .iter_all_entries()
        .any(|entry| joined.entry(entry.id()).is_none_or(|now| *now != *entry));
    let missing = plans.iter().filter(|planned| planned.row.status != JoinStatus::Duplicate).any(|planned| {
        match (other.entry(planned.id), joined.entry(planned.id)) {
            (Some(source), Some(copied)) => copied.fields != source.fields || copied.history != source.history,
            _ => true,
        }
    });
    changed || missing
}
