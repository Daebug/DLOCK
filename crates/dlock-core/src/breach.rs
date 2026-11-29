//! The optional leak check (off by default): asks Have I Been Pwned's Pwned Passwords "range" API
//! whether a password appears in known data breaches, without revealing it (k-anonymity). Only the
//! first 5 hex characters of each password's SHA-1 are sent; the service answers with every known
//! hash starting with them, and the match happens here. The network call itself is passed in, so
//! this module never goes online on its own and tests run offline.

use std::collections::{BTreeMap, HashMap};

use keepass::Database;
use serde::Serialize;
use sha1::{Digest, Sha1};

use crate::entries;

/// Characters of the SHA-1 (uppercase hex) that are sent.
pub const PREFIX_LEN: usize = 5;

/// A password to check: the entry and its password's SHA-1 (40 uppercase hex characters). Kept in
/// Rust only; no `Debug`, so the hash can't be printed.
pub struct Candidate {
    id: String,
    hash: String,
}

/// A password found in breaches. The hash stays in Rust (not serialized) so a later look can tell
/// whether the entry still has that password.
pub struct Leak {
    id: String,
    count: u64,
    hash: String,
}

/// What the UI gets for a leaked password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeakRow {
    pub id: String,
    /// How many times the password appears in the breach data.
    pub count: u64,
}

/// Every entry outside the Recycle Bin that has a password.
pub fn candidates(db: &Database) -> Vec<Candidate> {
    entries::live_entries(db)
        .filter_map(|entry| {
            let password = entry.get_password().filter(|password| !password.is_empty())?;
            Some(Candidate { id: entry.id().to_string(), hash: sha1_hex(password) })
        })
        .collect()
}

/// Checks the candidates, calling `fetch(prefix)` once per distinct 5-character prefix; `fetch`
/// returns the API's answer for that prefix. Stops at the first failed call.
pub fn check<E>(
    candidates: &[Candidate],
    mut fetch: impl FnMut(&str) -> Result<String, E>,
) -> Result<Vec<Leak>, E> {
    let mut by_prefix: BTreeMap<&str, Vec<&Candidate>> = BTreeMap::new();
    for candidate in candidates {
        by_prefix.entry(&candidate.hash[..PREFIX_LEN]).or_default().push(candidate);
    }
    let mut leaks = Vec::new();
    for (prefix, group) in by_prefix {
        let known = parse_range(&fetch(prefix)?);
        for candidate in group {
            if let Some(&count) = known.get(&candidate.hash[PREFIX_LEN..]) {
                leaks.push(Leak { id: candidate.id.clone(), count, hash: candidate.hash.clone() });
            }
        }
    }
    Ok(leaks)
}

/// The leaks whose entry still has the leaked password (changed or deleted ones drop out).
pub fn still_current(db: &Database, leaks: &[Leak]) -> Vec<LeakRow> {
    let current: HashMap<String, String> =
        candidates(db).into_iter().map(|candidate| (candidate.id, candidate.hash)).collect();
    leaks
        .iter()
        .filter(|leak| current.get(&leak.id) == Some(&leak.hash))
        .map(|leak| LeakRow { id: leak.id.clone(), count: leak.count })
        .collect()
}

/// The range API's answer: one `SUFFIX:COUNT` line per known hash (35 hex characters after the
/// prefix). Padding lines (count 0, sent because of `Add-Padding: true`) and unreadable lines are
/// ignored.
pub fn parse_range(body: &str) -> HashMap<String, u64> {
    body.lines()
        .filter_map(|line| {
            let (suffix, count) = line.trim().split_once(':')?;
            let count: u64 = count.trim().parse().ok()?;
            let suffix = suffix.trim().to_ascii_uppercase();
            let valid = suffix.len() == 40 - PREFIX_LEN && suffix.bytes().all(|byte| byte.is_ascii_hexdigit());
            (valid && count > 0).then_some((suffix, count))
        })
        .collect()
}

/// The SHA-1 of the text as 40 uppercase hex characters (the API's format).
fn sha1_hex(text: &str) -> String {
    Sha1::digest(text.as_bytes()).iter().map(|byte| format!("{byte:02X}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_known_values() {
        // FIPS 180 test vector and the API documentation's example ("P@ssw0rd").
        assert_eq!(sha1_hex("abc"), "A9993E364706816ABA3E25717850C26C9CD0D89D");
        assert_eq!(sha1_hex("P@ssw0rd"), "21BD12DC183F740EE76F27B78EB39C8AD972A757");
    }
}
