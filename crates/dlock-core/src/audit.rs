//! The local security audit behind the Security section: weak passwords, passwords used by more
//! than one entry, and logins without 2FA. Everything runs on the device; the result names entries
//! by id only and never carries a password.

use std::collections::HashMap;

use keepass::Database;
use keepass::db::{EntryRef, fields};
use serde::Serialize;

use crate::entries::{self, WIFI_GROUP};
use crate::join;
use crate::totp;

/// zxcvbn scores 0–4; this score and below counts as weak (crackable with about 10^8 guesses or
/// fewer, i.e. quickly by an offline attacker).
const WEAK_UP_TO: u8 = 2;

/// What the audit found for one entry. Entries without any finding aren't listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRow {
    pub id: String,
    /// The password is easy to guess.
    pub weak: bool,
    /// How many other logins use the same password (0 = not reused). Wi-Fi networks aren't
    /// counted: sharing a password with a router isn't a login being reused.
    pub reused_with: usize,
    /// A login with a website and a password, but no 2FA.
    pub missing_otp: bool,
}

/// Audits every entry outside the Recycle Bin. Entries without a password are skipped.
pub fn audit(db: &Database) -> Vec<AuditRow> {
    let logins: Vec<(EntryRef<'_>, bool)> = entries::live_entries(db)
        .filter(|entry| !password(entry).is_empty())
        .map(|entry| {
            let wifi = join::group_path(db, &entry) == [WIFI_GROUP];
            (entry, wifi)
        })
        .collect();

    let mut uses: HashMap<&str, usize> = HashMap::new();
    for (entry, wifi) in &logins {
        if !wifi {
            *uses.entry(password(entry)).or_default() += 1;
        }
    }

    logins
        .iter()
        .filter_map(|(entry, wifi)| {
            let password = password(entry);
            let row = AuditRow {
                id: entry.id().to_string(),
                weak: is_weak(password, entry),
                reused_with: if *wifi { 0 } else { uses[password] - 1 },
                missing_otp: !wifi && has_website(entry) && !totp::has_otp(entry),
            };
            (row.weak || row.reused_with > 0 || row.missing_otp).then_some(row)
        })
        .collect()
}

fn password<'a>(entry: &'a EntryRef<'_>) -> &'a str {
    entry.get_password().unwrap_or_default()
}

/// zxcvbn's estimate, also checking whether the password is built from the entry's own title,
/// username or website (e.g. "Example2024" for example.com).
fn is_weak(password: &str, entry: &EntryRef<'_>) -> bool {
    let host = entry
        .get(fields::URL)
        .and_then(|url| url::Url::parse(url).ok())
        .and_then(|url| url.host_str().map(str::to_string));
    let mut inputs: Vec<&str> = [entry.get(fields::TITLE), entry.get(fields::USERNAME)]
        .into_iter()
        .flatten()
        .filter(|text| !text.is_empty())
        .collect();
    if let Some(host) = host.as_deref() {
        inputs.push(host);
        inputs.extend(host.split('.').filter(|part| part.len() > 2));
    }
    u8::from(zxcvbn::zxcvbn(password, &inputs).score()) <= WEAK_UP_TO
}

fn has_website(entry: &EntryRef<'_>) -> bool {
    entry.get(fields::URL).is_some_and(|url| !url.trim().is_empty())
}
