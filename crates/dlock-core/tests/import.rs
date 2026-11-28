//! Tests for reading CSV exports and the import preview. All data here is fake.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{fast_kdf, PASSWORD};
use dlock_core::entries::{
    create_entry, delete_entry, entry_details, entry_password, list_entries, update_entry, EntryInput, EntrySummary,
    OtpChange,
};
use dlock_core::import::{
    self, check_mapping, preview, read_csv, CsvData, Field, ImportError, ImportPreview, ImportResult, RowStatus,
    MAX_CSV_BYTES,
};
use dlock_core::session::Session;
use dlock_core::vault::{self, VaultError};
use dlock_core::vault_file;
use dlock_core::SecretString;
use keepass::db::fields;
use keepass::Database;

const FIXTURE: &[u8] = include_bytes!("../../../test-fixtures/apple-sample.csv");
const APPLE_HEADER: &str = "Title,URL,Username,Password,Notes,OTPAuth";
const APPLE_MAPPING: [Field; 6] = [Field::Title, Field::Url, Field::Username, Field::Password, Field::Notes, Field::Otp];

fn empty_vault() -> Database {
    vault::new_database(&fast_kdf())
}

fn add_entry(db: &mut Database, title: &str, url: &str, username: &str, password: &str) -> String {
    let input = EntryInput {
        title: title.to_string(),
        username: username.to_string(),
        password: Some(password.to_string()),
        url: url.to_string(),
        notes: String::new(),
        tags: Vec::new(),
        otp: OtpChange::Keep,
    };
    create_entry(db, &input).expect("create entry")
}

/// The preview of an Apple-layout CSV (header row added) against `db`.
fn apple_preview(db: &Database, rows: &str) -> ImportPreview {
    let csv = read_csv(format!("{APPLE_HEADER}\n{rows}").as_bytes()).expect("read CSV");
    preview(db, &csv, &APPLE_MAPPING).expect("preview")
}

fn statuses(preview: &ImportPreview) -> Vec<RowStatus> {
    preview.rows.iter().map(|row| row.status).collect()
}

#[test]
fn fixture_headers_are_detected() {
    let csv = read_csv(FIXTURE).expect("read fixture");
    assert_eq!(csv.headers(), ["Title", "URL", "Username", "Password", "Notes", "OTPAuth"]);
    assert_eq!(csv.detect_mapping(), APPLE_MAPPING);
    assert_eq!(csv.row_count(), 4);
}

#[test]
fn fixture_preview_shows_rows_without_secrets() {
    let csv = read_csv(FIXTURE).expect("read fixture");
    let preview = preview(&empty_vault(), &csv, &csv.detect_mapping()).expect("preview");
    assert_eq!(preview.problem, None);
    assert!(preview.columns.iter().all(|column| column.recognized));

    let titles: Vec<&str> = preview.rows.iter().map(|row| row.title.as_str()).collect();
    assert_eq!(titles, ["example.com (test@example.com)", "Shop, Inc.", "Café ✓", "Broken 2FA"]);
    let shop = &preview.rows[1];
    assert_eq!(shop.url, "https://shop.example.com/login");
    assert!(shop.has_password && shop.has_notes && shop.has_otp);
    assert_eq!(shop.otp_error, None);
    let cafe = &preview.rows[2];
    assert_eq!(cafe.username, "tést@example.com");
    assert!(!cafe.has_otp, "an empty OTPAuth cell means no 2FA");
    assert_eq!(cafe.otp_error, None);
    assert_eq!(statuses(&preview), [RowStatus::New; 4]);

    let shown = format!("{preview:?}");
    for secret in ["Test123!", "Test,123!", "Pässwörd123!", "Line one", "日本語", "JBSWY3DPEHPK3PXP"] {
        assert!(!shown.contains(secret), "the preview must not contain {secret:?}");
    }
}

#[test]
fn rows_report_the_line_they_start_on() {
    let csv = read_csv(FIXTURE).expect("read fixture");
    let preview = preview(&empty_vault(), &csv, &APPLE_MAPPING).expect("preview");
    let lines: Vec<u64> = preview.rows.iter().map(|row| row.line).collect();
    // The Shop row's notes span lines 3 and 4.
    assert_eq!(lines, [2, 3, 5, 6]);
}

#[test]
fn unreadable_2fa_is_reported_without_the_link() {
    let csv = read_csv(FIXTURE).expect("read fixture");
    let preview = preview(&empty_vault(), &csv, &APPLE_MAPPING).expect("preview");
    let broken = &preview.rows[3];
    assert!(!broken.has_otp);
    assert_eq!(broken.otp_error.as_deref(), Some("only time-based codes (TOTP) are supported"));
    assert_eq!(broken.status, RowStatus::New, "imported without 2FA");
}

#[test]
fn quoted_fields_keep_commas_quotes_and_newlines() {
    let preview = apple_preview(
        &empty_vault(),
        "\"Title, with comma\",https://a.example.com,\"say \"\"hi\"\"\",Test123!,\"one\ntwo\",",
    );
    assert_eq!(preview.rows[0].title, "Title, with comma");
    assert_eq!(preview.rows[0].username, "say \"hi\"");
    assert!(preview.rows[0].has_notes);
}

#[test]
fn byte_order_mark_and_crlf_are_handled() {
    let text = format!("\u{feff}{APPLE_HEADER}\r\nSite,https://a.example.com,test@example.com,Test123!,,\r\n");
    let csv = read_csv(text.as_bytes()).expect("read CSV");
    assert_eq!(csv.headers()[0], "Title");
    assert_eq!(csv.detect_mapping(), APPLE_MAPPING);
    let preview = preview(&empty_vault(), &csv, &APPLE_MAPPING).expect("preview");
    assert_eq!(preview.rows[0].title, "Site");
    assert_eq!(preview.rows[0].url, "https://a.example.com");
}

#[test]
fn headers_match_ignoring_case_spaces_and_separators() {
    let csv = read_csv(b" title ,WEBSITE,User Name,PASSWORD,note,otp_auth\na,b,c,d,e,\n").expect("read CSV");
    assert_eq!(csv.headers()[0], "title", "header names are trimmed");
    assert_eq!(csv.detect_mapping(), APPLE_MAPPING);
}

#[test]
fn unknown_columns_are_not_imported_until_chosen() {
    let csv = read_csv(b"Title,URL,Username,Password,Group\na,b,c,d,e\n").expect("read CSV");
    let mapping = csv.detect_mapping();
    assert_eq!(mapping[4], Field::Ignore);
    let preview = preview(&empty_vault(), &csv, &mapping).expect("preview");
    assert!(!preview.columns[4].recognized);
    assert_eq!(preview.columns[4].header, "Group");
    assert_eq!(preview.problem, None);

    // The user can put the column into a field instead.
    let mut chosen = mapping.clone();
    chosen[4] = Field::Notes;
    let preview = dlock_core::import::preview(&empty_vault(), &csv, &chosen).expect("preview");
    assert!(preview.rows[0].has_notes);
}

#[test]
fn invalid_mappings_are_explained_in_the_preview() {
    let csv = read_csv(b"Site,Secret\na,b\n").expect("read CSV");
    let detected = csv.detect_mapping();
    assert_eq!(detected, [Field::Ignore, Field::Ignore]);
    let preview = preview(&empty_vault(), &csv, &detected).expect("preview");
    assert_eq!(preview.problem.as_deref(), Some("no column is set to \"Password\""));
    assert!(preview.rows.is_empty());
    assert_eq!(preview.columns.len(), 2);
}

#[test]
fn mapping_checks() {
    let csv = read_csv(b"a,b,c\n1,2,3\n").expect("read CSV");
    let check = |mapping: &[Field]| check_mapping(&csv, mapping);
    assert_eq!(check(&[Field::Title, Field::Password, Field::Ignore]), Ok(()));
    assert_eq!(check(&[Field::Url, Field::Password, Field::Notes]), Ok(()));
    assert_eq!(check(&[Field::Title, Field::Username, Field::Notes]), Err(ImportError::MissingPassword));
    assert_eq!(check(&[Field::Username, Field::Password, Field::Notes]), Err(ImportError::MissingTitleOrUrl));
    assert_eq!(check(&[Field::Title, Field::Password, Field::Title]), Err(ImportError::FieldTwice("Title")));
    assert_eq!(check(&[Field::Title, Field::Password]), Err(ImportError::WrongMappingLength));
    assert_eq!(
        preview(&empty_vault(), &csv, &[Field::Title]).map(|_| ()),
        Err(ImportError::WrongMappingLength)
    );
}

#[test]
fn two_title_headers_need_a_choice() {
    let csv = read_csv(b"Title,Name,Password\na,b,c\n").expect("read CSV");
    let preview = preview(&empty_vault(), &csv, &csv.detect_mapping()).expect("preview");
    assert_eq!(
        preview.problem.as_deref(),
        Some("more than one column is set to \"Title\"; set the extra ones to \"Don't import\"")
    );
}

#[test]
fn wrong_column_count_names_the_line_only() {
    let text = format!("{APPLE_HEADER}\nok,https://a.example.com,u,Test123!,,\nbad,SecretValue,Test123!\n");
    let err = read_csv(text.as_bytes()).map(|_| ()).unwrap_err();
    assert_eq!(err, ImportError::WrongColumnCount { line: 3, expected: 6, found: 3 });
    let message = err.to_string();
    assert_eq!(message, "line 3 has 3 columns, but the header row has 6");
    assert!(!message.contains("SecretValue") && !message.contains("Test123!"));
}

#[test]
fn non_utf8_text_is_refused_with_its_line() {
    let mut bytes = format!("{APPLE_HEADER}\nok,https://a.example.com,u,Test123!,,\n").into_bytes();
    bytes.extend_from_slice(b"bad,https://b.example.com,u,P\xe4ss,,\n");
    assert_eq!(read_csv(&bytes).map(|_| ()), Err(ImportError::NotUtf8 { line: 3 }));
}

#[test]
fn size_and_empty_files_are_refused() {
    assert_eq!(read_csv(&vec![b'a'; MAX_CSV_BYTES + 1]).map(|_| ()), Err(ImportError::TooLarge));
    assert_eq!(read_csv(b"").map(|_| ()), Err(ImportError::Empty));
    assert_eq!(read_csv(APPLE_HEADER.as_bytes()).map(|_| ()), Err(ImportError::NoRows));
}

#[test]
fn blank_lines_are_skipped_and_empty_rows_marked() {
    let preview = apple_preview(&empty_vault(), "a,https://a.example.com,u,Test123!,,\n\n,,,,,\n");
    assert_eq!(statuses(&preview), [RowStatus::New, RowStatus::Empty]);
}

#[test]
fn rows_matching_vault_entries_are_duplicates() {
    let mut db = empty_vault();
    add_entry(&mut db, "Example", "https://Example.com", "test@example.com", "Test123!");
    let preview = apple_preview(
        &db,
        "Other title,https://example.com/,test@example.com,Test123!,,\n\
         Changed,https://example.com,test@example.com,Test456!,,\n\
         Other user,https://example.com,other@example.com,Test123!,,\n",
    );
    assert_eq!(
        statuses(&preview),
        [RowStatus::Duplicate, RowStatus::Similar, RowStatus::New]
    );
}

#[test]
fn repeated_rows_in_the_csv_are_duplicates() {
    let preview = apple_preview(
        &empty_vault(),
        "Site,https://a.example.com,u,Test123!,,\n\
         Site,https://a.example.com,u,Test123!,,\n\
         Site,https://a.example.com,u,Test456!,,\n\
         Site,https://a.example.com,u,Test456!,,\n",
    );
    assert_eq!(
        statuses(&preview),
        [RowStatus::New, RowStatus::Duplicate, RowStatus::Similar, RowStatus::Duplicate]
    );
}

#[test]
fn a_row_with_new_2fa_is_not_a_duplicate() {
    let mut db = empty_vault();
    add_entry(&mut db, "Example", "https://example.com", "test@example.com", "Test123!");
    let link = "otpauth://totp/Example:test@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
    let preview = apple_preview(
        &db,
        &format!(
            "Example,https://example.com,test@example.com,Test123!,,{link}
             Example,https://example.com,test@example.com,Test123!,,{link}
             Example,https://example.com,test@example.com,Test123!,,
"
        ),
    );
    // Skipping the first row would lose its 2FA; the later ones lose nothing.
    assert_eq!(
        statuses(&preview),
        [RowStatus::Similar, RowStatus::Duplicate, RowStatus::Duplicate]
    );
}

#[test]
fn a_row_matching_an_entry_with_the_same_2fa_is_a_duplicate() {
    let mut db = empty_vault();
    let input = EntryInput {
        title: "Example".to_string(),
        username: "test@example.com".to_string(),
        password: Some("Test123!".to_string()),
        url: "https://example.com".to_string(),
        notes: String::new(),
        tags: Vec::new(),
        otp: OtpChange::SetupKey { key: "JBSWY3DPEHPK3PXP".to_string() },
    };
    create_entry(&mut db, &input).expect("create entry");
    // Same secret and settings under another name; then a different secret, and other settings.
    let preview = apple_preview(
        &db,
        "Example,https://example.com,test@example.com,Test123!,,otpauth://totp/x?secret=jbswy3dpehpk3pxp
         Example,https://example.com,test@example.com,Test123!,,otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ
         Example,https://example.com,test@example.com,Test123!,,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8
",
    );
    assert_eq!(statuses(&preview), [RowStatus::Duplicate, RowStatus::Similar, RowStatus::Similar]);
}

#[test]
fn logins_without_website_or_username_are_told_apart_by_title() {
    let mut db = empty_vault();
    add_entry(&mut db, "Door code", "", "", "1234");
    let preview = apple_preview(&db, "Door code,,,1234,,\nAlarm code,,,1234,,\n");
    assert_eq!(statuses(&preview), [RowStatus::Duplicate, RowStatus::New]);
}

#[test]
fn recycle_bin_entries_are_not_duplicates() {
    let mut db = empty_vault();
    let id = add_entry(&mut db, "Example", "https://example.com", "test@example.com", "Test123!");
    delete_entry(&mut db, &id).expect("delete");
    let preview = apple_preview(&db, "Example,https://example.com,test@example.com,Test123!,,\n");
    assert_eq!(statuses(&preview), [RowStatus::New]);
}

/// A new, saved vault in an empty folder for one test.
fn new_session(test_name: &str) -> Session {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("import").join(test_name);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clear test folder");
    }
    fs::create_dir_all(&dir).expect("create test folder");
    let path: PathBuf = dir.join("vault.kdbx");
    Session::create(path, SecretString::from(PASSWORD), &fast_kdf()).expect("create vault")
}

fn apple_csv(rows: &str) -> CsvData {
    read_csv(format!("{APPLE_HEADER}
{rows}").as_bytes()).expect("read CSV")
}

fn import_into(session: &mut Session, csv: &CsvData) -> Result<ImportResult, VaultError> {
    session.edit(|db| import::apply(db, csv, &APPLE_MAPPING))
}

fn by_title<'a>(entries: &'a [EntrySummary], title: &str) -> &'a EntrySummary {
    entries
        .iter()
        .find(|entry| entry.title == title)
        .unwrap_or_else(|| panic!("no entry \"{title}\""))
}

const ROUND_TRIP_ROWS: &str = "\"Shop, Inc.\",https://shop.example.com/login,test@example.com,\"Test,123!\"\"\",\"Line one
Line two\",otpauth://totp/Shop:test@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Shop&digits=8&algorithm=SHA256
Café ✓,https://cafe.example.org/,tést@example.com,Pässwörd123!,Notes 日本語,
Broken 2FA,https://broken.example.com/,test@example.com,Test123!,,otpauth://hotp/Broken?secret=JBSWY3DPEHPK3PXP
";

#[test]
fn imported_entries_round_trip_through_the_vault_file() {
    let mut session = new_session("round_trip");
    let result = import_into(&mut session, &apple_csv(ROUND_TRIP_ROWS)).expect("import");
    assert_eq!((result.imported, result.with_otp, result.duplicates, result.empty), (3, 1, 0, 0));

    let db = vault_file::open(session.path(), PASSWORD).expect("reopen vault");
    let entries = list_entries(&db);
    assert_eq!(entries.len(), 3);

    let shop = by_title(&entries, "Shop, Inc.");
    assert_eq!(shop.url, "https://shop.example.com/login");
    assert_eq!(shop.username, "test@example.com");
    assert!(shop.has_otp);
    assert_eq!(entry_password(&db, &shop.id).unwrap(), "Test,123!\"");
    let details = entry_details(&db, &shop.id).unwrap();
    assert_eq!(details.notes, "Line one
Line two");
    let otp = details.otp.expect("2FA imported");
    assert_eq!((otp.issuer.as_str(), otp.account.as_str(), otp.digits), ("Shop", "test@example.com", 8));
    let link = db
        .iter_all_entries()
        .find(|entry| entry.get(fields::TITLE) == Some("Shop, Inc."))
        .and_then(|entry| entry.get(fields::OTP).map(str::to_string))
        .expect("otp field");
    assert!(link.starts_with("otpauth://totp/Shop:test%40example.com?secret=JBSWY3DPEHPK3PXP"), "{link}");

    let cafe = by_title(&entries, "Café ✓");
    assert_eq!(cafe.username, "tést@example.com");
    assert!(!cafe.has_otp);
    assert_eq!(entry_password(&db, &cafe.id).unwrap(), "Pässwörd123!");
    assert_eq!(entry_details(&db, &cafe.id).unwrap().notes, "Notes 日本語");

    let broken = by_title(&entries, "Broken 2FA");
    assert!(!broken.has_otp, "unreadable 2FA isn't stored");
}

#[test]
fn result_points_out_unreadable_2fa_and_similar_entries() {
    let mut session = new_session("result_lists");
    let rows = format!("{ROUND_TRIP_ROWS}Shop again,https://shop.example.com/login,test@example.com,Other1!,,
");
    let result = import_into(&mut session, &apple_csv(&rows)).expect("import");

    assert_eq!(result.imported, 4);
    assert_eq!(result.unreadable_otp.len(), 1);
    let broken = &result.unreadable_otp[0];
    assert_eq!((broken.title.as_str(), broken.line), ("Broken 2FA", 5));
    assert_eq!(broken.otp_error.as_deref(), Some("only time-based codes (TOTP) are supported"));
    assert_eq!(result.similar.len(), 1);
    assert_eq!(result.similar[0].title, "Shop again");
    let db = session.vault().unwrap();
    assert_eq!(entry_details(db, &result.similar[0].id).unwrap().title, "Shop again");
}

#[test]
fn importing_the_same_csv_twice_adds_nothing() {
    let mut session = new_session("twice");
    let csv = apple_csv(ROUND_TRIP_ROWS);
    import_into(&mut session, &csv).expect("first import");
    let second = import_into(&mut session, &csv).expect("second import");

    assert_eq!((second.imported, second.duplicates), (0, 3));
    let db = vault_file::open(session.path(), PASSWORD).expect("reopen vault");
    assert_eq!(list_entries(&db).len(), 3);
}

#[test]
fn failed_save_leaves_the_vault_unchanged() {
    let mut session = new_session("save_fails");
    let before = fs::read(session.path()).expect("read vault");
    // A folder where the temp file should go makes the save fail.
    fs::create_dir(session.path().with_extension("kdbx.tmp")).expect("block temp file");

    let result = import_into(&mut session, &apple_csv(ROUND_TRIP_ROWS));

    assert!(matches!(result, Err(VaultError::Io(_))), "got {result:?}");
    assert!(list_entries(session.vault().unwrap()).is_empty());
    assert_eq!(fs::read(session.path()).expect("read vault"), before);
}

#[test]
fn invalid_mapping_imports_nothing() {
    let mut db = empty_vault();
    let csv = apple_csv(ROUND_TRIP_ROWS);
    let mut mapping = APPLE_MAPPING;
    mapping[3] = Field::Ignore;

    let result = import::apply(&mut db, &csv, &mapping);

    assert!(matches!(result, Err(VaultError::Import(ImportError::MissingPassword))), "got {result:?}");
    assert!(list_entries(&db).is_empty());
}

/// Exact copies of the entries with these ids (fields incl. `otp`, tags, times, history).
fn snapshot(db: &Database, ids: &[String]) -> Vec<keepass::db::Entry> {
    ids.iter()
        .map(|id| {
            let entry = db.iter_all_entries().find(|entry| entry.id().to_string() == *id).expect("entry");
            (*entry).clone()
        })
        .collect()
}

#[test]
fn import_never_changes_existing_entries() {
    let mut session = new_session("keeps_existing");
    let with_2fa = EntryInput {
        title: "Bank".to_string(),
        username: "test@example.com".to_string(),
        password: Some("Test123!".to_string()),
        url: "https://bank.example.com".to_string(),
        notes: "Existing notes".to_string(),
        tags: vec!["work".to_string()],
        otp: OtpChange::SetupKey { key: "JBSWY3DPEHPK3PXP".to_string() },
    };
    let ids = session
        .edit(|db| {
            let bank = create_entry(db, &with_2fa)?;
            // An edit gives the entry a history version.
            let changed = EntryInput { password: Some("Test456!".to_string()), otp: OtpChange::Keep, ..with_2fa.clone() };
            update_entry(db, &bank, &changed)?;
            let shop = add_entry(db, "Shop", "https://shop.example.com", "test@example.com", "Test123!");
            Ok(vec![bank, shop])
        })
        .expect("create entries");
    let before = snapshot(&vault_file::open(session.path(), PASSWORD).expect("reopen"), &ids);
    assert!(before[0].history.as_ref().is_some_and(|history| !history.get_entries().is_empty()));

    let rows = "\
Bank,https://bank.example.com,test@example.com,Test456!,,\n\
Bank,https://bank.example.com,test@example.com,Test456!,,otpauth://totp/Bank?secret=GEZDGNBVGY3TQOJQ\n\
Bank,https://bank.example.com,test@example.com,Other1!,,\n\
Shop,https://shop.example.com,test@example.com,Test123!,,otpauth://totp/Shop?secret=JBSWY3DPEHPK3PXP\n\
New,https://new.example.com,test@example.com,Test123!,,\n";
    let result = import_into(&mut session, &apple_csv(rows)).expect("import");
    assert_eq!((result.imported, result.duplicates, result.similar.len()), (4, 1, 3));

    assert_eq!(snapshot(session.vault().unwrap(), &ids), before.clone(), "in memory");
    let reopened = vault_file::open(session.path(), PASSWORD).expect("reopen");
    assert_eq!(snapshot(&reopened, &ids), before, "on disk");
    assert_eq!(list_entries(&reopened).len(), 6);
}
