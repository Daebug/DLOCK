//! Autofill (Android and the desktop browser extension): finding form fields, matching entries,
//! fill values and "Remember for this app". All data here is fake.

mod common;

use common::{fast_kdf, PASSWORD};
use dlock_core::autofill::{
    chooser_list, classify, entry_matches_web, fill_values, find_matches, find_web_matches, remember_app,
    web_page, FieldInfo, FormFields, MatchRequest,
};
use dlock_core::entries::{delete_entry, list_entries};
use dlock_core::vault::{self, VaultError};
use keepass::db::{fields, Entry, EntryRef};
use keepass::Database;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-fixtures/keepassxc-sample.kdbx");
/// A fake TOTP key (RFC 6238 test secret).
const OTP_LINK: &str = "otpauth://totp/Example:test@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example";

// Android InputType values.
const TEXT: u32 = 0x1;
const TEXT_PASSWORD: u32 = 0x81;
const TEXT_EMAIL: u32 = 0x21;
const NUMBER: u32 = 0x2;

fn text_field() -> FieldInfo {
    FieldInfo { is_text: true, input_type: TEXT, ..FieldInfo::default() }
}

fn with_hint(hint: &str) -> FieldInfo {
    FieldInfo { hints: vec![hint.into()], ..text_field() }
}

fn password_field() -> FieldInfo {
    FieldInfo { input_type: TEXT_PASSWORD, ..text_field() }
}

fn web_field(html_type: &str, name: &str, autocomplete: &str) -> FieldInfo {
    FieldInfo {
        html_type: html_type.into(),
        html_name: name.into(),
        html_autocomplete: autocomplete.into(),
        ..text_field()
    }
}

/// Adds an entry with these fields and returns its id.
fn add(db: &mut Database, title: &str, extra: &[(&str, &str)]) -> String {
    db.root_mut()
        .add_entry()
        .edit(|entry| {
            entry.set_unprotected(fields::TITLE, title);
            entry.set_unprotected(fields::USERNAME, "test@example.com");
            entry.set_protected(fields::PASSWORD, "Test123!");
            for (name, value) in extra {
                entry.set_unprotected(*name, *value);
            }
        })
        .id()
        .to_string()
}

fn titles_for(db: &Database, package: &str, web_domain: Option<&str>) -> Vec<String> {
    let request = MatchRequest { package: package.into(), web_domain: web_domain.map(Into::into) };
    find_matches(db, &request).into_iter().map(|entry| entry.title).collect()
}

fn entry<'a>(db: &'a Database, id: &str) -> EntryRef<'a> {
    db.iter_all_entries().find(|entry| entry.id().to_string() == id).expect("entry exists")
}

fn history(entry: &Entry) -> &[Entry] {
    entry.history.as_ref().map_or(&[], |history| history.get_entries())
}

fn reopen(db: &mut Database) -> Database {
    let mut bytes = Vec::new();
    vault::save(db, &mut bytes, PASSWORD).expect("save");
    vault::open(&mut &bytes[..], PASSWORD).expect("reopen")
}

// --- Finding the fields ---

#[test]
fn android_hints_find_username_and_password() {
    let form = [with_hint("emailAddress"), with_hint("password")];
    assert_eq!(classify(&form), FormFields { username: Some(0), passwords: vec![1], otp: None });
}

#[test]
fn input_types_find_fields_without_hints() {
    let form = [FieldInfo { input_type: TEXT_EMAIL, ..text_field() }, password_field()];
    assert_eq!(classify(&form), FormFields { username: Some(0), passwords: vec![1], otp: None });
}

#[test]
fn the_text_field_before_the_password_is_the_username() {
    let form = [text_field(), text_field(), password_field()];
    assert_eq!(classify(&form).username, Some(1));
}

#[test]
fn web_forms_use_autocomplete_and_input_types() {
    let form = [
        web_field("hidden", "csrf", ""),
        web_field("text", "login", "username"),
        web_field("password", "pass", "current-password"),
    ];
    assert_eq!(classify(&form), FormFields { username: Some(1), passwords: vec![2], otp: None });
}

#[test]
fn new_password_fields_are_not_filled() {
    let form = [
        web_field("email", "email", "email"),
        web_field("password", "new", "new-password"),
        web_field("password", "confirm", "new-password"),
    ];
    assert_eq!(classify(&form), FormFields { username: Some(0), passwords: vec![], otp: None });
}

#[test]
fn code_fields_are_found_by_hint_autocomplete_or_name() {
    assert_eq!(classify(&[with_hint("2faAppOTPCode")]).otp, Some(0));
    assert_eq!(classify(&[with_hint("smsOTPCode")]).otp, Some(0));
    assert_eq!(classify(&[web_field("text", "code", "one-time-code")]).otp, Some(0));
    let named = FieldInfo { id_entry: "totp_input".into(), input_type: NUMBER, ..FieldInfo::default() };
    assert_eq!(classify(&[named]).otp, Some(0));
}

#[test]
fn a_numeric_password_style_code_field_is_a_code_not_a_password() {
    let code = FieldInfo { input_type: 0x12, hint_text: "Verification code".into(), ..FieldInfo::default() };
    assert_eq!(classify(&[code]), FormFields { username: None, passwords: vec![], otp: Some(0) });
}

#[test]
fn unrelated_forms_have_nothing_to_fill() {
    let search = FieldInfo { hint_text: "Search".into(), ..text_field() };
    assert!(classify(&[search]).is_empty());
    assert!(classify(&[]).is_empty());
}

// --- Matching entries ---

#[test]
fn apps_match_by_package_in_every_convention() {
    let mut db = vault::new_database(&fast_kdf());
    add(&mut db, "KeePassDX style", &[("AndroidApp", "com.example.app")]);
    add(&mut db, "KeePassDX second app", &[("AndroidApp", "com.other.app"), ("AndroidApp_1", "com.example.app")]);
    add(&mut db, "Keepass2Android URL", &[(fields::URL, "androidapp://com.example.app")]);
    add(&mut db, "Keepass2Android extra URL", &[("KP2A_URL_1", "androidapp://com.example.app")]);
    add(&mut db, "Other app", &[("AndroidApp", "com.example.other")]);
    add(&mut db, "Website only", &[(fields::URL, "https://example.com")]);

    assert_eq!(
        titles_for(&db, "com.example.app", None),
        ["Keepass2Android extra URL", "Keepass2Android URL", "KeePassDX second app", "KeePassDX style"]
    );
}

#[test]
fn browsers_match_by_domain_including_subdomains() {
    let mut db = vault::new_database(&fast_kdf());
    add(&mut db, "Main URL", &[(fields::URL, "https://www.example.com/login")]);
    add(&mut db, "KeePassXC extra URL", &[(fields::URL, "https://other.net"), ("KP2A_URL", "example.com")]);
    add(&mut db, "KeePassDX extra URL", &[("URL_1", "https://example.com")]);
    add(&mut db, "Lookalike", &[(fields::URL, "https://example.com.evil.net")]);
    add(&mut db, "Subdomain only", &[(fields::URL, "https://shop.example.com")]);

    assert_eq!(
        titles_for(&db, "com.android.chrome", Some("accounts.example.com")),
        ["KeePassDX extra URL", "KeePassXC extra URL", "Main URL"]
    );
    assert_eq!(titles_for(&db, "com.brave.browser", Some("shop.example.com")).len(), 4);
    assert!(titles_for(&db, "com.android.chrome", Some("evil.net")).is_empty());
}

#[test]
fn web_domains_from_other_apps_are_ignored() {
    let mut db = vault::new_database(&fast_kdf());
    add(&mut db, "Bank", &[(fields::URL, "https://bank.example.com")]);
    // An app showing the bank's page in its own WebView gets nothing.
    assert!(titles_for(&db, "com.example.app", Some("bank.example.com")).is_empty());
    // A browser without a domain (e.g. its own settings screen) gets nothing either.
    assert!(titles_for(&db, "com.android.chrome", None).is_empty());
}

#[test]
fn desktop_pages_match_like_android_browsers() {
    let mut db = vault::new_database(&fast_kdf());
    let main = add(&mut db, "Main URL", &[(fields::URL, "https://www.example.com/login")]);
    add(&mut db, "KeePassDX extra URL", &[("URL_1", "https://example.com")]);
    add(&mut db, "App only", &[("AndroidApp", "com.example.app"), (fields::URL, "androidapp://com.example.app")]);
    let lookalike = add(&mut db, "Lookalike", &[(fields::URL, "https://example.com.evil.net")]);

    let page = web_page("https://accounts.example.com/signin?next=/").expect("web page");
    let titles: Vec<String> = find_web_matches(&db, &page).into_iter().map(|entry| entry.title).collect();
    assert_eq!(titles, ["KeePassDX extra URL", "Main URL"]);
    assert!(entry_matches_web(&db, &main, &page).unwrap());
    assert!(!entry_matches_web(&db, &lookalike, &page).unwrap());
    assert!(matches!(entry_matches_web(&db, "missing", &page), Err(VaultError::EntryNotFound)));
}

#[test]
fn unencrypted_pages_get_only_entries_saved_for_http() {
    let mut db = vault::new_database(&fast_kdf());
    let secure = add(&mut db, "Secure", &[(fields::URL, "https://example.com")]);
    add(&mut db, "No scheme", &[(fields::URL, "example.com")]);
    let router = add(&mut db, "Router", &[(fields::URL, "HTTP://192.168.1.1/")]);
    add(&mut db, "Old site", &[("URL_1", "http://login.example.com")]);
    let titles = |url: &str| -> Vec<String> {
        find_web_matches(&db, &web_page(url).expect("web page")).into_iter().map(|entry| entry.title).collect()
    };

    assert!(titles("http://example.com/login").is_empty(), "never an https or scheme-less login");
    assert_eq!(titles("http://login.example.com/"), ["Old site"]);
    assert_eq!(titles("http://192.168.1.1/"), ["Router"]);
    assert!(!entry_matches_web(&db, &secure, &web_page("http://example.com").unwrap()).unwrap());
    // https pages are unchanged: they also get entries saved for http.
    assert_eq!(titles("https://example.com/"), ["No scheme", "Secure"]);
    assert_eq!(titles("https://login.example.com/"), ["No scheme", "Old site", "Secure"]);
    assert!(entry_matches_web(&db, &router, &web_page("https://192.168.1.1").unwrap()).unwrap());
}

#[test]
fn deleted_entries_are_never_offered() {
    let mut db = vault::new_database(&fast_kdf());
    let id = add(&mut db, "Deleted", &[("AndroidApp", "com.example.app")]);
    let web = add(&mut db, "Deleted site", &[(fields::URL, "https://example.com")]);
    delete_entry(&mut db, &id).expect("delete");
    delete_entry(&mut db, &web).expect("delete");
    assert!(titles_for(&db, "com.example.app", None).is_empty());
    assert!(find_web_matches(&db, &web_page("https://example.com").unwrap()).is_empty());
    assert!(chooser_list(&db).is_empty());
}

#[test]
fn matches_and_the_chooser_carry_no_passwords_and_flag_2fa() {
    let mut db = vault::new_database(&fast_kdf());
    add(&mut db, "b with 2FA", &[("AndroidApp", "com.example.app"), ("otp", OTP_LINK)]);
    add(&mut db, "A plain", &[]);

    let list = chooser_list(&db);
    assert_eq!(list.iter().map(|e| e.title.as_str()).collect::<Vec<_>>(), ["A plain", "b with 2FA"]);
    assert!(!list[0].has_otp && list[1].has_otp);
    let json = serde_json::to_string(&list).expect("json");
    assert!(!json.contains("Test123!"));
}

// --- Filling ---

#[test]
fn fill_values_include_the_current_2fa_code() {
    let mut db = vault::new_database(&fast_kdf());
    let id = add(&mut db, "With 2FA", &[("otp", OTP_LINK)]);
    let plain = add(&mut db, "Plain", &[]);

    // RFC 6238 test vector: SHA1 at 59 s gives 287082 (6 digits).
    let values = fill_values(&db, &id, 59).expect("values");
    assert_eq!(values.username, "test@example.com");
    assert_eq!(values.password, "Test123!");
    assert_eq!(values.otp.as_deref(), Some("287082"));
    assert_eq!(fill_values(&db, &plain, 59).expect("values").otp, None);
    assert!(matches!(fill_values(&db, "missing", 59), Err(VaultError::EntryNotFound)));
}

// --- Remember for this app ---

#[test]
fn remember_app_adds_android_app_and_keeps_everything_else() {
    let bytes = std::fs::read(FIXTURE).expect("read KeePassXC fixture");
    let mut db = vault::open(&mut &bytes[..], PASSWORD).expect("open KeePassXC fixture");
    let id = list_entries(&db).into_iter().find(|e| e.title == "Example 2FA").expect("2FA entry").id;
    let before = entry(&db, &id).fields.clone();
    let history_before = history(&entry(&db, &id)).len();

    assert!(remember_app(&mut db, &id, "com.example.app").expect("remember"));

    let after = entry(&db, &id);
    assert_eq!(after.get("AndroidApp"), Some("com.example.app"));
    assert!(!after.fields["AndroidApp"].is_protected());
    for (name, value) in &before {
        assert_eq!(after.fields.get(name).map(|v| v.get()), Some(value.get()), "field {name} changed");
    }
    assert_eq!(history(&after).len(), history_before + 1);

    let reopened = reopen(&mut db);
    assert_eq!(titles_for(&reopened, "com.example.app", None), ["Example 2FA"]);
    assert_eq!(entry(&reopened, &id).get("otp"), before.get("otp").map(|v| v.get().as_str()));
}

#[test]
fn remember_app_uses_the_next_free_name_and_skips_known_apps() {
    let mut db = vault::new_database(&fast_kdf());
    let id = add(&mut db, "Login", &[("AndroidApp", "com.first.app"), (fields::URL, "androidapp://com.second.app")]);

    assert!(!remember_app(&mut db, &id, "com.first.app").expect("known"));
    assert!(!remember_app(&mut db, &id, "com.second.app").expect("known"));
    assert!(history(&entry(&db, &id)).is_empty());

    assert!(remember_app(&mut db, &id, "com.third.app").expect("remember"));
    assert_eq!(entry(&db, &id).get("AndroidApp_1"), Some("com.third.app"));
}

#[test]
fn remember_app_refuses_bad_names_and_missing_entries() {
    let mut db = vault::new_database(&fast_kdf());
    let id = add(&mut db, "Login", &[]);
    assert!(matches!(remember_app(&mut db, &id, "not a package"), Err(VaultError::InvalidAppName)));
    assert!(matches!(remember_app(&mut db, "missing", "com.example.app"), Err(VaultError::EntryNotFound)));
    assert!(entry(&db, &id).get("AndroidApp").is_none());
}
