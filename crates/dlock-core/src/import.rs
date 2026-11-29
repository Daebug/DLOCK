//! Importing a password-manager CSV export (Apple Passwords first). The CSV is read into memory,
//! each column is matched to a DLOCK field (detected from the header row, then confirmed or
//! changed by the user), and the UI gets a preview that never contains passwords, notes or 2FA
//! secrets. Error messages name line numbers only, never cell text.
//!
//! [`apply`] only changes the vault in memory; run it inside [`crate::session::Session::edit`] so
//! the whole import is one safe-save, undone if anything fails.

use std::collections::{HashMap, HashSet};

use keepass::Database;
use keepass::db::fields;
use serde::{Deserialize, Serialize};

use crate::entries::{self, EntryInput, OtpChange};
use crate::totp::{self, OtpSettings};
use crate::vault::VaultError;

/// Largest CSV DLOCK reads. An export of thousands of passwords is far smaller.
pub const MAX_CSV_BYTES: usize = 10 * 1024 * 1024;

/// The DLOCK field a CSV column goes into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Field {
    Title,
    Url,
    Username,
    Password,
    Notes,
    /// An `otpauth://` link (Apple's `OTPAuth` column).
    Otp,
    /// The column isn't imported.
    Ignore,
}

impl Field {
    fn label(self) -> &'static str {
        match self {
            Self::Title => "Title",
            Self::Url => "Website",
            Self::Username => "Username",
            Self::Password => "Password",
            Self::Notes => "Notes",
            Self::Otp => "2FA",
            Self::Ignore => "Don't import",
        }
    }
}

/// Problems with a CSV or a column mapping. Messages never contain cell text, so they can't leak
/// a password.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    #[error("the file is larger than 10 MB, so it's probably not a password export")]
    TooLarge,
    #[error("the file is empty")]
    Empty,
    #[error("the file has a header row but no passwords")]
    NoRows,
    #[error("line {line} isn't UTF-8 text (export the CSV again)")]
    NotUtf8 { line: u64 },
    #[error("line {line} has {found} columns, but the header row has {expected}")]
    WrongColumnCount { line: u64, expected: u64, found: u64 },
    #[error("line {line} can't be read as CSV")]
    Unreadable { line: u64 },
    #[error("the column choices don't match the file's columns")]
    WrongMappingLength,
    #[error("more than one column is set to \"{0}\"; set the extra ones to \"Don't import\"")]
    FieldTwice(&'static str),
    #[error("no column is set to \"Password\"")]
    MissingPassword,
    #[error("no column is set to \"Title\" or \"Website\"")]
    MissingTitleOrUrl,
}

/// A CSV read into memory: the header row and the data rows. No `Debug`, so the passwords in it
/// can't be printed; freed memory is wiped by the app's zeroizing allocator.
pub struct CsvData {
    headers: Vec<String>,
    rows: Vec<CsvRow>,
}

struct CsvRow {
    /// Line in the file where the row starts (the header row is line 1).
    line: u64,
    cells: Vec<String>,
}

/// One CSV column as the preview shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Column {
    pub header: String,
    /// The field the column goes into with the mapping the preview was made with.
    pub field: Field,
    /// Whether DLOCK knows the header name (unknown columns start as "Don't import").
    pub recognized: bool,
}

/// What happens to a row on import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RowStatus {
    /// Imported as a new entry.
    New,
    /// Skipped: an entry (or an earlier row) has the same website, username and password, and the
    /// same 2FA or the row has none, so nothing would be lost.
    Duplicate,
    /// Imported, but an entry (or an earlier row) has the same website and username with a
    /// different password or 2FA; flagged so the user can tidy up.
    Similar,
    /// Skipped: no title, website, username or password.
    Empty,
}

/// One row of the preview. Has no password, notes or 2FA secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewRow {
    pub line: u64,
    pub title: String,
    pub username: String,
    pub url: String,
    pub has_password: bool,
    pub has_notes: bool,
    /// Whether the row has a readable 2FA link.
    pub has_otp: bool,
    /// Why the row's 2FA column can't be read; such rows are imported without 2FA.
    pub otp_error: Option<String>,
    pub status: RowStatus,
}

/// What the UI shows before anything is written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    pub columns: Vec<Column>,
    /// Why the mapping can't be imported yet; `rows` is empty then.
    pub problem: Option<String>,
    pub rows: Vec<PreviewRow>,
}

/// An imported entry the result screen points out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedEntry {
    pub id: String,
    /// The CSV line the entry came from.
    pub line: u64,
    pub title: String,
    /// Why its 2FA column couldn't be read, if that's why it's listed.
    pub otp_error: Option<String>,
}

/// What an import did. Has no passwords, notes or 2FA secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    /// Entries added.
    pub imported: usize,
    /// Of those, entries that got 2FA.
    pub with_otp: usize,
    /// Rows skipped as duplicates.
    pub duplicates: usize,
    /// Rows skipped as empty.
    pub empty: usize,
    /// Entries imported without 2FA because their 2FA column couldn't be read.
    pub unreadable_otp: Vec<ImportedEntry>,
    /// Entries with the same website and username as another entry but a different password or
    /// 2FA.
    pub similar: Vec<ImportedEntry>,
}

/// Reads a CSV export. The first row must be the header row; every row must have as many columns
/// as the header row. A UTF-8 byte-order mark is ignored (the `csv` crate strips it).
pub fn read_csv(bytes: &[u8]) -> Result<CsvData, ImportError> {
    if bytes.len() > MAX_CSV_BYTES {
        return Err(ImportError::TooLarge);
    }
    let mut reader = csv::ReaderBuilder::new().has_headers(false).from_reader(bytes);
    let mut records = reader.records();
    let headers = match records.next() {
        None => return Err(ImportError::Empty),
        Some(record) => record.map_err(read_error)?.iter().map(|header| header.trim().to_string()).collect(),
    };
    let rows = records
        .map(|record| {
            let record = record.map_err(read_error)?;
            Ok(CsvRow {
                line: record.position().map_or(0, |position| position.line()),
                cells: record.iter().map(str::to_string).collect(),
            })
        })
        .collect::<Result<Vec<_>, ImportError>>()?;
    if rows.is_empty() {
        return Err(ImportError::NoRows);
    }
    Ok(CsvData { headers, rows })
}

impl CsvData {
    pub fn headers(&self) -> &[String] {
        &self.headers
    }

    /// Number of data rows (without the header row).
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// The field each column goes into, guessed from its header name; unknown names (and blank
    /// ones) get [`Field::Ignore`]. Two columns can get the same field, e.g. two "Title" headers;
    /// [`check_mapping`] then asks the user to choose.
    pub fn detect_mapping(&self) -> Vec<Field> {
        self.headers.iter().map(|header| known_field(header).unwrap_or(Field::Ignore)).collect()
    }
}

/// The field a header name stands for, ignoring case, spaces, `_` and `-` ("User Name" =
/// "username"). Covers Apple's export (`Title,URL,Username,Password,Notes,OTPAuth`) and the names
/// Chrome and other managers commonly use.
fn known_field(header: &str) -> Option<Field> {
    let name: String = header
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_' && *c != '-')
        .flat_map(char::to_lowercase)
        .collect();
    Some(match name.as_str() {
        "title" | "name" => Field::Title,
        "url" | "website" => Field::Url,
        "username" | "user" | "login" => Field::Username,
        "password" => Field::Password,
        "notes" | "note" => Field::Notes,
        "otpauth" | "otp" | "totp" => Field::Otp,
        _ => return None,
    })
}

/// Checks a column mapping (one field per column): each field at most once, a password column,
/// and a title or website column.
pub fn check_mapping(csv: &CsvData, mapping: &[Field]) -> Result<(), ImportError> {
    if mapping.len() != csv.headers.len() {
        return Err(ImportError::WrongMappingLength);
    }
    let mut seen = HashSet::new();
    for field in mapping.iter().filter(|field| **field != Field::Ignore) {
        if !seen.insert(*field) {
            return Err(ImportError::FieldTwice(field.label()));
        }
    }
    if !seen.contains(&Field::Password) {
        return Err(ImportError::MissingPassword);
    }
    if !seen.contains(&Field::Title) && !seen.contains(&Field::Url) {
        return Err(ImportError::MissingTitleOrUrl);
    }
    Ok(())
}

/// The preview for a mapping: the columns, and what happens to each row given the entries already
/// in the vault. An invalid mapping isn't an error here (the UI shows the columns so the user can
/// fix it); it's reported in [`ImportPreview::problem`]. Only a mapping of the wrong length is.
pub fn preview(db: &Database, csv: &CsvData, mapping: &[Field]) -> Result<ImportPreview, ImportError> {
    if mapping.len() != csv.headers.len() {
        return Err(ImportError::WrongMappingLength);
    }
    let columns = csv
        .headers
        .iter()
        .zip(mapping)
        .map(|(header, field)| Column {
            header: header.clone(),
            field: *field,
            recognized: known_field(header).is_some(),
        })
        .collect();
    let (problem, rows) = match plan(db, csv, mapping) {
        Err(err) => (Some(err.to_string()), Vec::new()),
        Ok(plans) => (None, plans.iter().map(PlannedRow::preview).collect()),
    };
    Ok(ImportPreview { columns, problem, rows })
}

/// Adds every row the preview marks as new or similar to the vault's root group, with
/// 2FA from a readable `otpauth://` link (rows whose link can't be read are imported without it).
/// Duplicate and empty rows are skipped, so importing the same CSV again adds nothing.
pub fn apply(db: &mut Database, csv: &CsvData, mapping: &[Field]) -> Result<ImportResult, VaultError> {
    let plans = plan(db, csv, mapping)?;
    let mut result = ImportResult {
        imported: 0,
        with_otp: 0,
        duplicates: 0,
        empty: 0,
        unreadable_otp: Vec::new(),
        similar: Vec::new(),
    };
    for row in plans {
        match row.status {
            RowStatus::Duplicate => {
                result.duplicates += 1;
                continue;
            }
            RowStatus::Empty => {
                result.empty += 1;
                continue;
            }
            RowStatus::New | RowStatus::Similar => {}
        }
        let otp = match &row.otp {
            Some(Ok(settings)) => OtpChange::Link { link: settings.to_otpauth() },
            None | Some(Err(_)) => OtpChange::Keep,
        };
        let input = EntryInput {
            title: row.title.to_string(),
            username: row.username.to_string(),
            password: Some(row.password.to_string()),
            url: row.url.to_string(),
            notes: row.notes.to_string(),
            tags: Vec::new(),
            otp,
        };
        let id = entries::create_entry(db, &input)?;
        result.imported += 1;
        let imported = |otp_error: Option<String>| ImportedEntry {
            id: id.clone(),
            line: row.line,
            title: row.title.to_string(),
            otp_error,
        };
        match &row.otp {
            Some(Ok(_)) => result.with_otp += 1,
            Some(Err(reason)) => result.unreadable_otp.push(imported(Some(reason.clone()))),
            None => {}
        }
        if row.status == RowStatus::Similar {
            result.similar.push(imported(None));
        }
    }
    Ok(result)
}

/// A row's values under a mapping, with what will happen to it.
struct PlannedRow<'a> {
    line: u64,
    title: &'a str,
    username: &'a str,
    password: &'a str,
    url: &'a str,
    notes: &'a str,
    /// The row's 2FA if it has a readable link, or why it can't be read.
    otp: Option<Result<OtpSettings, String>>,
    status: RowStatus,
}

impl PlannedRow<'_> {
    fn preview(&self) -> PreviewRow {
        PreviewRow {
            line: self.line,
            title: self.title.to_string(),
            username: self.username.to_string(),
            url: self.url.to_string(),
            has_password: !self.password.is_empty(),
            has_notes: !self.notes.trim().is_empty(),
            has_otp: matches!(self.otp, Some(Ok(_))),
            otp_error: self.otp.as_ref().and_then(|otp| otp.as_ref().err().cloned()),
            status: self.status,
        }
    }
}

/// Reads every row under a (checked) mapping and decides what happens to it. Rows are compared
/// with the vault's entries outside the Recycle Bin and with the earlier rows that get imported.
fn plan<'a>(db: &Database, csv: &'a CsvData, mapping: &[Field]) -> Result<Vec<PlannedRow<'a>>, ImportError> {
    check_mapping(csv, mapping)?;
    let column = |field: Field| mapping.iter().position(|mapped| *mapped == field);
    let (title, url, username, password, notes, otp) = (
        column(Field::Title),
        column(Field::Url),
        column(Field::Username),
        column(Field::Password),
        column(Field::Notes),
        column(Field::Otp),
    );

    let existing: Vec<_> = entries::live_entries(db).collect();
    // The (password, 2FA) pairs known for each login: from the vault, then from the rows imported
    // so far. An entry's unreadable 2FA counts as none here, so a row with 2FA never matches it.
    let mut known: HashMap<LoginKey, Vec<(&str, Option<OtpSettings>)>> = HashMap::new();
    for entry in &existing {
        let get = |name| entry.get(name).unwrap_or_default();
        let otp = totp::entry_otp(entry).and_then(Result::ok);
        known
            .entry(LoginKey::new(get(fields::TITLE), get(fields::URL), get(fields::USERNAME)))
            .or_default()
            .push((get(fields::PASSWORD), otp));
    }

    let mut plans = Vec::with_capacity(csv.rows.len());
    for row in &csv.rows {
        let cell = |index: Option<usize>| index.map_or("", |index| row.cells[index].as_str());
        let mut planned = PlannedRow {
            line: row.line,
            title: cell(title),
            username: cell(username),
            password: cell(password),
            url: cell(url),
            notes: cell(notes),
            otp: Some(cell(otp))
                .filter(|link| !link.trim().is_empty())
                .map(|link| OtpSettings::from_otpauth(link).map_err(|err| err.to_string())),
            status: RowStatus::New,
        };
        let blank = [planned.title, planned.url, planned.username, planned.password]
            .iter()
            .all(|text| text.trim().is_empty());
        if blank {
            planned.status = RowStatus::Empty;
        } else {
            // Unreadable 2FA isn't imported, so it can't be lost by skipping the row.
            let row_otp = planned.otp.as_ref().and_then(|otp| otp.as_ref().ok());
            let logins = known
                .entry(LoginKey::new(planned.title, planned.url, planned.username))
                .or_default();
            let same = |(password, otp): &(&str, Option<OtpSettings>)| {
                *password == planned.password
                    && row_otp.is_none_or(|row_otp| otp.as_ref().is_some_and(|otp| otp.same_codes(row_otp)))
            };
            if logins.iter().any(same) {
                planned.status = RowStatus::Duplicate;
            } else {
                if !logins.is_empty() {
                    planned.status = RowStatus::Similar;
                }
                logins.push((planned.password, row_otp.cloned()));
            }
        }
        plans.push(planned);
    }
    Ok(plans)
}

/// Which login an entry or row is, for finding duplicates: its website (trimmed, any case, no
/// trailing `/`) and username (trimmed). Entries with neither are told apart by their title.
#[derive(PartialEq, Eq, Hash)]
pub(crate) struct LoginKey {
    url: String,
    username: String,
    title: String,
}

impl LoginKey {
    pub(crate) fn new(title: &str, url: &str, username: &str) -> Self {
        let url = url.trim().trim_end_matches('/').to_lowercase();
        let username = username.trim().to_string();
        let title = if url.is_empty() && username.is_empty() {
            title.trim().to_lowercase()
        } else {
            String::new()
        };
        Self { url, username, title }
    }
}

/// Turns a `csv` error into a message with the line number only (its own messages can quote the
/// file's bytes).
fn read_error(err: csv::Error) -> ImportError {
    let line = err.position().map_or(0, |position| position.line());
    match err.kind() {
        csv::ErrorKind::Utf8 { .. } => ImportError::NotUtf8 { line },
        csv::ErrorKind::UnequalLengths { expected_len, len, .. } => ImportError::WrongColumnCount {
            line,
            expected: *expected_len,
            found: *len,
        },
        _ => ImportError::Unreadable { line },
    }
}
