//! Sync merge: brings another copy of the same vault into this one with keepass's
//! `Database::merge` (KeePassXC's rules: entries matched by UUID, the newest edit wins, the other
//! version goes into the entry's history, moves and deletions follow their times). DLOCK adds its
//! own rules around it:
//! - only copies of the same vault (same root group) are merged; keepass panics on unrelated ones;
//! - vaults with attachments are refused (keepass doesn't merge them yet);
//! - 2FA is never erased: if the merged entry lost its `otp` field, the newest one is put back;
//! - a final check cancels the whole merge if any entry or any current 2FA would be lost.
//!
//! Change only through [`crate::session::Session::edit`], so the result is safely saved with backups.

use std::collections::HashSet;

use keepass::Database;
use keepass::db::{Entry, EntryId, GroupId, Times, fields};
use serde::Serialize;

use crate::entries::live_entries;
use crate::totp::has_otp;

#[derive(Debug, thiserror::Error)]
pub enum MergeError {
    #[error("the other vault isn't a copy of this vault")]
    NotSameVault,

    #[error("a vault has attachments, which sync can't merge yet; nothing was changed")]
    HasAttachments,

    #[error("the vaults couldn't be merged: {0}")]
    Keepass(#[from] keepass::db::merge::MergeError),

    #[error("the merge would have lost an entry or a 2FA code, so nothing was changed")]
    WouldLoseData,
}

/// What a merge changed in this vault, by entry title (never field values).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeSummary {
    /// New entries from the other vault.
    pub added: Vec<String>,
    /// Entries whose contents or group changed (including ones taken back out of the Recycle Bin).
    pub changed: Vec<String>,
    /// Entries moved to the Recycle Bin ("Recently Deleted") or deleted for good on the other side.
    pub deleted: Vec<String>,
    /// Entries whose 2FA was put back because the newer version had none.
    pub kept_otp: Vec<String>,
}

impl MergeSummary {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.deleted.is_empty() && self.kept_otp.is_empty()
    }
}

/// Merges `other` into `dest`. On any error `dest` is left unchanged.
pub fn merge(dest: &mut Database, other: &Database) -> Result<MergeSummary, MergeError> {
    if dest.root().id() != other.root().id() {
        return Err(MergeError::NotSameVault);
    }
    if dest.num_attachments() > 0 || other.num_attachments() > 0 {
        return Err(MergeError::HasAttachments);
    }

    let mut merged = dest.clone();
    merged.merge(other)?;
    join_recycle_bins(&mut merged, other)?;
    let kept_otp = keep_otp(&mut merged, dest, other);
    if loses_data(&merged, dest, other) {
        return Err(MergeError::WouldLoseData);
    }

    let summary = summarize(dest, &merged, kept_otp);
    *dest = merged;
    Ok(summary)
}

/// keepass doesn't merge the vault's settings, so a Recycle Bin the other device created is just a
/// group here, and two devices may each have made their own. Both devices pick the same bin (the
/// smaller UUID) and move the other bin group inside it, so its entries stay deleted everywhere.
fn join_recycle_bins(merged: &mut Database, other: &Database) -> Result<(), MergeError> {
    let bins: Vec<GroupId> = [merged.meta.recyclebin_uuid, other.meta.recyclebin_uuid]
        .into_iter()
        .flatten()
        .map(GroupId::from_uuid)
        .filter(|id| merged.group(*id).is_some())
        .collect();
    let (Some(&keep), Some(&extra)) = (bins.iter().min_by_key(|id| id.uuid()), bins.iter().max_by_key(|id| id.uuid()))
    else {
        return Ok(());
    };
    if merged.meta.recyclebin_uuid != Some(keep.uuid()) {
        merged.meta.recyclebin_uuid = Some(keep.uuid());
        merged.meta.recyclebin_changed = Some(Times::now());
    }
    let already_inside = merged.group(extra).and_then(|group| group.parent().map(|parent| parent.id())) == Some(keep);
    if extra != keep && !already_inside {
        let mut group = merged.group_mut(extra).ok_or(MergeError::WouldLoseData)?;
        group.move_to(keep).map_err(keepass::db::merge::MergeError::from)?;
        group.times.location_changed = Some(Times::now());
    }
    Ok(())
}

/// Puts back the newest `otp` value of `before` / `other` into every merged entry that has none,
/// as a new edit (old version in history, current time) so other devices take it too. Returns
/// the titles of those entries.
fn keep_otp(merged: &mut Database, before: &Database, other: &Database) -> Vec<String> {
    let ids: Vec<EntryId> = merged.iter_all_entries().map(|entry| entry.id()).collect();
    let mut titles = Vec::new();
    for id in ids {
        if merged.entry(id).is_some_and(|entry| has_otp(&entry)) {
            continue;
        }
        let newest = [before.entry(id), other.entry(id)]
            .into_iter()
            .flatten()
            .filter(|entry| has_otp(entry))
            .max_by_key(|entry| entry.times.last_modification);
        let Some(otp) = newest.and_then(|entry| entry.fields.get(fields::OTP).cloned()) else {
            continue;
        };
        if let Some(mut entry) = merged.entry_mut(id) {
            entry.edit_tracking(|entry| {
                entry.set(fields::OTP, otp);
                entry.times.last_modification = Some(Times::now());
            });
            titles.push(title(&entry));
        }
    }
    titles
}

/// Whether an entry of `before` or `other` is missing from `merged` (unless deleted for good on
/// purpose, which keepass records in `deleted_objects`), or a current `otp` value of either is
/// neither current nor in the history of that entry in `merged`.
fn loses_data(merged: &Database, before: &Database, other: &Database) -> bool {
    [before, other].into_iter().flat_map(|db| db.iter_all_entries()).any(|entry| {
        let Some(result) = merged.entry(entry.id()) else {
            return !merged.deleted_objects.contains_key(&entry.id().uuid());
        };
        let Some(otp) = entry.get(fields::OTP).filter(|_| has_otp(&entry)) else {
            return false;
        };
        let history = result.history.iter().flat_map(|history| history.get_entries());
        !std::iter::once(&*result).chain(history).any(|version| version.get(fields::OTP) == Some(otp))
    })
}

fn summarize(before: &Database, after: &Database, kept_otp: Vec<String>) -> MergeSummary {
    let live_before: HashSet<EntryId> = live_entries(before).map(|entry| entry.id()).collect();
    let live_after: HashSet<EntryId> = live_entries(after).map(|entry| entry.id()).collect();
    let mut summary = MergeSummary { kept_otp, ..MergeSummary::default() };

    for entry in after.iter_all_entries() {
        let id = entry.id();
        let (was_live, is_live) = (live_before.contains(&id), live_after.contains(&id));
        match before.entry(id) {
            None if is_live => summary.added.push(title(&entry)),
            Some(_) if was_live && !is_live => summary.deleted.push(title(&entry)),
            Some(old) if is_live && contents(&old) != contents(&entry) => summary.changed.push(title(&entry)),
            _ => {}
        }
    }
    for entry in live_entries(before).filter(|entry| after.entry(entry.id()).is_none()) {
        summary.deleted.push(title(&entry));
    }
    for list in [&mut summary.added, &mut summary.changed, &mut summary.deleted, &mut summary.kept_otp] {
        list.sort();
    }
    summary
}

/// The entry without its history and times, to compare what it holds and where it is.
fn contents(entry: &Entry) -> Entry {
    let mut entry = entry.clone();
    entry.history = None;
    entry.times = Times::default();
    entry
}

fn title(entry: &Entry) -> String {
    entry.get(fields::TITLE).unwrap_or_default().to_string()
}

#[cfg(test)]
mod tests {
    use keepass::db::Value;

    use super::*;

    fn vault_with_bank() -> (Database, EntryId) {
        let mut db = Database::new();
        let id = db
            .root_mut()
            .add_entry()
            .edit(|entry| {
                entry.set_unprotected(fields::TITLE, "Bank");
                entry.set(fields::OTP, Value::protected("otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP"));
            })
            .id();
        (db, id)
    }

    #[test]
    fn the_guard_catches_a_missing_entry() {
        let (before, id) = vault_with_bank();
        let mut merged = before.clone();
        merged.entry_mut(id).unwrap().remove();
        assert!(loses_data(&merged, &before, &before));

        merged.deleted_objects.insert(id.uuid(), None);
        assert!(!loses_data(&merged, &before, &before), "deleted for good on purpose");
    }

    #[test]
    fn the_guard_catches_a_lost_2fa() {
        let (before, id) = vault_with_bank();
        let mut merged = before.clone();
        merged.entry_mut(id).unwrap().fields.remove(fields::OTP);
        assert!(loses_data(&merged, &before, &before));

        // Kept in history counts as kept (the newer 2FA replaced it).
        merged.entry_mut(id).unwrap().edit_tracking(|entry| {
            entry.set(fields::OTP, Value::protected("otpauth://totp/Bank?secret=GEZDGNBVGY3TQOJQ"));
        });
        assert!(loses_data(&merged, &before, &before), "history version has no 2FA either");
        let mut merged = before.clone();
        merged.entry_mut(id).unwrap().edit_tracking(|entry| {
            entry.set(fields::OTP, Value::protected("otpauth://totp/Bank?secret=GEZDGNBVGY3TQOJQ"));
        });
        assert!(!loses_data(&merged, &before, &before));
    }
}
