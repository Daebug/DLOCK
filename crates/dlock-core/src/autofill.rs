//! Autofill: which fields of a login form are the username, password and 2FA code, which entries
//! belong to the app or website asking, and what to fill. Used by the Android autofill service
//! (Kotlin sends a description of the form's fields) and the desktop browser extension (which sends
//! the page's `<input>` attributes); nothing here touches Android or a browser.
//!
//! An entry belongs to an app or website through any of these (KeePass-family conventions):
//! - its URL, KeePassXC's additional URLs (`KP2A_URL…` fields) and KeePassDX's (`URL_1`, `URL_2`…);
//! - Keepass2Android's `androidapp://<package>` in any of those;
//! - KeePassDX's `AndroidApp`, `AndroidApp_1`… fields holding a package name (what DLOCK writes).

use keepass::Database;
use keepass::db::{Entry, Times, Value, fields};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::entries::{self, find, live_entries};
use crate::totp;
use crate::vault::VaultError;

/// Field name KeePassDX uses for an Android app's package name (more: `AndroidApp_1`, …).
const ANDROID_APP_FIELD: &str = "AndroidApp";
/// Prefix of KeePassXC's additional-URL fields (any name starting with it counts).
const ADDITIONAL_URL_PREFIX: &str = "KP2A_URL";
/// Keepass2Android's URL scheme for apps.
const ANDROID_APP_SCHEME: &str = "androidapp://";

/// Browsers whose reported web domain is trusted. In any other app a web domain is ignored: an
/// app showing a bank's page in its own WebView could read what DLOCK fills in. On Android the
/// domain also arrives only from a package signed with the browser's certificate on Google's list
/// (Kotlin's `Browsers`), so an app installed under one of these names gets no website's entries.
/// Keep the `<queries>` list in the plugin's `AndroidManifest.xml` the same (Android 11+ hides
/// packages it doesn't name).
const BROWSERS: &[&str] = &[
    "com.android.chrome",
    "com.chrome.beta",
    "com.chrome.dev",
    "com.chrome.canary",
    "com.brave.browser",
    "com.brave.browser_beta",
    "com.brave.browser_nightly",
    "org.mozilla.firefox",
    "org.mozilla.firefox_beta",
    "org.mozilla.fenix",
    "com.microsoft.emmx",
    "com.sec.android.app.sbrowser",
    "com.opera.browser",
    "com.duckduckgo.mobile.android",
    "com.vivaldi.browser",
    "com.mi.globalbrowser",
    "com.heytap.browser",
];

/// One form field as Kotlin reads it from Android's description of the screen. Missing values
/// are empty.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FieldInfo {
    /// Android autofill hints, e.g. `username`, `password`, `2faAppOTPCode`.
    pub hints: Vec<String>,
    /// Android `InputType` bits (0 if unknown).
    pub input_type: u32,
    /// Whether the field takes text (Android `AUTOFILL_TYPE_TEXT`).
    pub is_text: bool,
    /// For web pages: the `<input>` element's attributes.
    pub html_type: String,
    pub html_name: String,
    pub html_id: String,
    pub html_autocomplete: String,
    /// Android view id name (e.g. `login_email`) and the hint text shown in the empty field.
    pub id_entry: String,
    pub hint_text: String,
}

/// Indexes (into the list Kotlin sent) of the fields to fill.
#[derive(Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FormFields {
    pub username: Option<usize>,
    pub passwords: Vec<usize>,
    pub otp: Option<usize>,
}

impl FormFields {
    pub fn is_empty(&self) -> bool {
        self.username.is_none() && self.passwords.is_empty() && self.otp.is_none()
    }
}

/// Which app (and, for browsers, which website) asks for autofill.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MatchRequest {
    pub package: String,
    pub web_domain: Option<String>,
}

/// An entry offered in the autofill list. No password.
#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutofillEntry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub has_otp: bool,
}

/// What to fill for the entry the user picked.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FillValues {
    pub title: String,
    pub username: String,
    pub password: String,
    /// The current 2FA code, if the entry has readable 2FA.
    pub otp: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Username,
    Password,
    /// A new password (sign-up, change password): DLOCK doesn't fill those.
    NewPassword,
    Otp,
    Other,
}

// Android InputType bits (android.text.InputType).
const CLASS_MASK: u32 = 0x0000_000f;
const VARIATION_MASK: u32 = 0x0000_0ff0;
const CLASS_TEXT: u32 = 1;
const CLASS_NUMBER: u32 = 2;
const TEXT_PASSWORD: u32 = 0x80;
const TEXT_VISIBLE_PASSWORD: u32 = 0x90;
const TEXT_WEB_PASSWORD: u32 = 0xe0;
const TEXT_EMAIL: u32 = 0x20;
const TEXT_WEB_EMAIL: u32 = 0xd0;
const NUMBER_PASSWORD: u32 = 0x10;

const OTP_WORDS: &[&str] = &[
    "otp", "2fa", "totp", "mfa", "one-time", "onetime", "one_time", "verification", "verify",
    "authenticator", "authcode", "auth_code", "auth-code", "securitycode", "security_code",
    "security code", "twofactor", "two-factor", "two_factor", "2-step", "2step",
];
const USERNAME_WORDS: &[&str] = &["user", "login", "email", "e-mail", "account", "identifier"];
const PASSWORD_WORDS: &[&str] = &["password", "passwd", "pwd"];

/// Finds the username, password and 2FA fields of a form.
pub fn classify(form: &[FieldInfo]) -> FormFields {
    let kinds: Vec<Kind> = form.iter().map(kind_of).collect();
    let passwords: Vec<usize> = indexes_of(&kinds, Kind::Password).collect();
    let otp = indexes_of(&kinds, Kind::Otp).next();
    let first_password = passwords.first().copied();

    let username = match first_password {
        // The username field before the password, or else the text field right before it.
        Some(password) => indexes_of(&kinds, Kind::Username)
            .filter(|&index| index < password)
            .last()
            .or_else(|| {
                (0..password)
                    .rev()
                    .find(|&index| kinds[index] == Kind::Other && looks_like_text(&form[index]))
            }),
        None => indexes_of(&kinds, Kind::Username).next(),
    };
    FormFields { username, passwords, otp }
}

fn indexes_of(kinds: &[Kind], wanted: Kind) -> impl Iterator<Item = usize> + '_ {
    kinds.iter().enumerate().filter(move |(_, kind)| **kind == wanted).map(|(index, _)| index)
}

fn kind_of(field: &FieldInfo) -> Kind {
    if field.html_type.eq_ignore_ascii_case("hidden") {
        return Kind::Other;
    }
    if let Some(kind) = field.hints.iter().find_map(|hint| kind_of_hint(hint)) {
        return kind;
    }
    if let Some(kind) = field.html_autocomplete.split_whitespace().find_map(kind_of_autocomplete) {
        return kind;
    }
    let words = format!("{} {} {} {}", field.id_entry, field.html_name, field.html_id, field.hint_text)
        .to_lowercase();
    // Codes are often numeric or password-style fields, so their names are checked first.
    if contains_any(&words, OTP_WORDS) {
        return Kind::Otp;
    }
    if field.html_type.eq_ignore_ascii_case("password") || is_password_input(field.input_type) {
        return Kind::Password;
    }
    if field.html_type.eq_ignore_ascii_case("email") || is_email_input(field.input_type) {
        return Kind::Username;
    }
    if contains_any(&words, PASSWORD_WORDS) && looks_like_text(field) {
        return Kind::Password;
    }
    if contains_any(&words, USERNAME_WORDS) && looks_like_text(field) {
        return Kind::Username;
    }
    Kind::Other
}

/// Android's own hints (View.AUTOFILL_HINT_*, androidx HintConstants) and web hints, any case.
fn kind_of_hint(hint: &str) -> Option<Kind> {
    let hint = hint.to_ascii_lowercase();
    match hint.as_str() {
        "username" | "emailaddress" | "email" => Some(Kind::Username),
        "password" | "current-password" => Some(Kind::Password),
        "newpassword" | "new-password" => Some(Kind::NewPassword),
        "2faappotpcode" | "one-time-code" => Some(Kind::Otp),
        _ if hint.starts_with("smsotpcode") => Some(Kind::Otp),
        _ => None,
    }
}

/// HTML `autocomplete` tokens (https://html.spec.whatwg.org/#autofill).
fn kind_of_autocomplete(token: &str) -> Option<Kind> {
    match token.to_ascii_lowercase().as_str() {
        "username" | "email" => Some(Kind::Username),
        "current-password" => Some(Kind::Password),
        "new-password" => Some(Kind::NewPassword),
        "one-time-code" => Some(Kind::Otp),
        _ => None,
    }
}

fn is_password_input(input_type: u32) -> bool {
    let variation = input_type & VARIATION_MASK;
    match input_type & CLASS_MASK {
        CLASS_TEXT => matches!(variation, TEXT_PASSWORD | TEXT_VISIBLE_PASSWORD | TEXT_WEB_PASSWORD),
        CLASS_NUMBER => variation == NUMBER_PASSWORD,
        _ => false,
    }
}

fn is_email_input(input_type: u32) -> bool {
    input_type & CLASS_MASK == CLASS_TEXT && matches!(input_type & VARIATION_MASK, TEXT_EMAIL | TEXT_WEB_EMAIL)
}

fn looks_like_text(field: &FieldInfo) -> bool {
    field.is_text
        && matches!(field.html_type.to_ascii_lowercase().as_str(), "" | "text" | "email" | "tel")
}

fn contains_any(text: &str, words: &[&str]) -> bool {
    words.iter().any(|word| text.contains(word))
}

/// The entries for the app or website asking, sorted by title. A browser without a web domain,
/// or DLOCK itself, gets none.
pub fn find_matches(db: &Database, request: &MatchRequest) -> Vec<AutofillEntry> {
    let package = request.package.trim();
    if is_browser(package) {
        // Android reports the domain only, so the page counts as https.
        return match request.web_domain.as_deref().and_then(page_host) {
            Some(host) => find_web_matches(db, &WebPage { host, insecure: false }),
            None => Vec::new(),
        };
    }
    let mut matches: Vec<AutofillEntry> = live_entries(db)
        .filter(|entry| targets(entry).any(|target| matches!(target, Target::App(app) if app == package)))
        .map(|entry| autofill_entry(&entry))
        .collect();
    sort(&mut matches);
    matches
}

/// A web page asking for a login: its host (normalised like entry hosts) and whether it was loaded
/// without encryption (`http:`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebPage {
    pub host: String,
    pub insecure: bool,
}

/// The entries for a web page from [`web_page`] (desktop browser extension), sorted by title.
pub fn find_web_matches(db: &Database, page: &WebPage) -> Vec<AutofillEntry> {
    let mut matches: Vec<AutofillEntry> = live_entries(db)
        .filter(|entry| belongs_to_page(entry, page))
        .map(|entry| autofill_entry(&entry))
        .collect();
    sort(&mut matches);
    matches
}

/// Whether entry `id` belongs to `page`: the browser extension only gets values for entries that
/// match the page they are filled into.
pub fn entry_matches_web(db: &Database, id: &str, page: &WebPage) -> Result<bool, VaultError> {
    let entry = find(db, id)?;
    Ok(belongs_to_page(&entry, page))
}

/// The page at an address from a desktop browser. Only `https:` and `http:` pages count (never
/// `file:`, `chrome:`, extension pages…).
pub fn web_page(url: &str) -> Option<WebPage> {
    let parsed = Url::parse(url.trim()).ok()?;
    let insecure = match parsed.scheme() {
        "https" => false,
        "http" => true,
        _ => return None,
    };
    Some(WebPage { host: normalized_host(&parsed)?, insecure })
}

/// An `http:` page only gets entries saved with an `http://` address: anyone on the same network
/// can change an unencrypted page, so it never gets an https site's login.
fn belongs_to_page(entry: &Entry, page: &WebPage) -> bool {
    targets(entry).any(|target| {
        matches!(target, Target::Web { host, http } if host_matches(&page.host, &host) && (http || !page.insecure))
    })
}

/// Every entry outside the Recycle Bin, for "Choose from DLOCK…", sorted by title.
pub fn chooser_list(db: &Database) -> Vec<AutofillEntry> {
    let mut list: Vec<AutofillEntry> = live_entries(db).map(|entry| autofill_entry(&entry)).collect();
    sort(&mut list);
    list
}

/// The values to fill for the entry the user picked, with its current 2FA code if it has one.
pub fn fill_values(db: &Database, id: &str, unix_seconds: u64) -> Result<FillValues, VaultError> {
    let entry = find(db, id)?;
    Ok(FillValues {
        title: entry.get(fields::TITLE).unwrap_or_default().to_string(),
        username: entry.get(fields::USERNAME).unwrap_or_default().to_string(),
        password: entries::entry_password(db, id)?,
        otp: totp::has_otp(&entry)
            .then(|| entries::otp_code(db, id, unix_seconds).ok().map(|code| code.code))
            .flatten(),
    })
}

/// "Remember for this app": adds `package` to the entry as KeePassDX's `AndroidApp` field (or the
/// next free `AndroidApp_N`). The previous version goes into the entry's history; nothing else
/// changes. Returns false (and changes nothing) if the entry already belongs to that app.
pub fn remember_app(db: &mut Database, id: &str, package: &str) -> Result<bool, VaultError> {
    if !is_package_name(package) {
        return Err(VaultError::InvalidAppName);
    }
    let entry = find(db, id)?;
    if targets(&entry).any(|target| target == Target::App(package.to_string())) {
        return Ok(false);
    }
    let name = (0..)
        .map(|n| if n == 0 { ANDROID_APP_FIELD.to_string() } else { format!("{ANDROID_APP_FIELD}_{n}") })
        .find(|name| !entry.fields.contains_key(name))
        .expect("a free field name always exists");
    let entry_id = entry.id();
    let mut entry = db.entry_mut(entry_id).ok_or(VaultError::EntryNotFound)?;
    entry.edit_tracking(|entry| {
        entry.set(name, Value::unprotected(package));
        entry.times.last_modification = Some(Times::now());
    });
    Ok(true)
}

/// A Java package name: at least two dot-separated parts of letters, digits and `_`, each
/// starting with a letter.
fn is_package_name(name: &str) -> bool {
    let parts: Vec<&str> = name.split('.').collect();
    name.len() <= 255
        && parts.len() >= 2
        && parts.iter().all(|part| {
            part.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

pub fn is_browser(package: &str) -> bool {
    BROWSERS.contains(&package)
}

#[derive(Debug, PartialEq)]
enum Target {
    App(String),
    /// `http`: the saved address explicitly starts with `http://`.
    Web { host: String, http: bool },
}

/// The apps and websites an entry belongs to (see the module docs).
fn targets(entry: &Entry) -> impl Iterator<Item = Target> + '_ {
    entry.fields.iter().filter_map(|(name, value)| {
        let text = value.get().trim();
        if text.is_empty() {
            return None;
        }
        if name == ANDROID_APP_FIELD || numbered(name, ANDROID_APP_FIELD) {
            return Some(Target::App(text.to_string()));
        }
        let is_url = name == fields::URL || name.starts_with(ADDITIONAL_URL_PREFIX) || numbered(name, "URL");
        if !is_url {
            return None;
        }
        match text.get(..ANDROID_APP_SCHEME.len()) {
            Some(scheme) if scheme.eq_ignore_ascii_case(ANDROID_APP_SCHEME) => {
                Some(Target::App(text[ANDROID_APP_SCHEME.len()..].trim_end_matches('/').to_string()))
            }
            _ => entry_host(text).map(|host| Target::Web {
                host,
                http: text.get(..7).is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://")),
            }),
        }
    })
}

/// `name` is `base_1`, `base_2`, … (KeePassDX's numbering).
fn numbered(name: &str, base: &str) -> bool {
    name.strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('_'))
        .is_some_and(|number| !number.is_empty() && number.chars().all(|c| c.is_ascii_digit()))
}

/// The host of an entry's URL (scheme optional), lowercase, without `www.` or a trailing dot.
fn entry_host(url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok().filter(|u| u.has_host()).or_else(|| Url::parse(&format!("https://{url}")).ok())?;
    normalized_host(&parsed)
}

/// The host of the page Android reports (a domain, no scheme).
fn page_host(domain: &str) -> Option<String> {
    let domain = domain.trim();
    if domain.is_empty() {
        return None;
    }
    Url::parse(&format!("https://{domain}/")).ok().as_ref().and_then(normalized_host)
}

fn normalized_host(url: &Url) -> Option<String> {
    match url.host()? {
        Host::Domain(domain) => {
            let domain = domain.trim_end_matches('.');
            let domain = domain.strip_prefix("www.").unwrap_or(domain);
            (!domain.is_empty()).then(|| domain.to_string())
        }
        ip => Some(ip.to_string()),
    }
}

/// The page is the entry's host or one of its subdomains (never the other way round). An entry
/// host without a dot (e.g. `com`) only matches exactly, so it can't match a whole top-level domain.
fn host_matches(page: &str, entry: &str) -> bool {
    page == entry
        || (entry.contains('.')
            && entry.parse::<std::net::IpAddr>().is_err()
            && page.strip_suffix(entry).is_some_and(|rest| rest.ends_with('.')))
}

fn autofill_entry(entry: &Entry) -> AutofillEntry {
    AutofillEntry {
        id: entry.id().to_string(),
        title: entry.get(fields::TITLE).unwrap_or_default().to_string(),
        username: entry.get(fields::USERNAME).unwrap_or_default().to_string(),
        has_otp: totp::has_otp(entry),
    }
}

fn sort(list: &mut [AutofillEntry]) {
    list.sort_by(|a, b| {
        a.title
            .to_lowercase()
            .cmp(&b.title.to_lowercase())
            .then_with(|| a.username.to_lowercase().cmp(&b.username.to_lowercase()))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_match_themselves_and_subdomains_only() {
        assert!(host_matches("example.com", "example.com"));
        assert!(host_matches("login.example.com", "example.com"));
        assert!(!host_matches("example.com", "login.example.com"));
        assert!(!host_matches("badexample.com", "example.com"));
        assert!(!host_matches("example.com.evil.net", "example.com"));
        assert!(!host_matches("example.com", "com"));
        assert!(host_matches("192.168.1.10", "192.168.1.10"));
        assert!(!host_matches("1.192.168.1.10", "192.168.1.10"));
    }

    #[test]
    fn entry_hosts_are_normalized() {
        assert_eq!(entry_host("https://www.Example.com./login").as_deref(), Some("example.com"));
        assert_eq!(entry_host("example.com").as_deref(), Some("example.com"));
        assert_eq!(entry_host("example.com:8443/path").as_deref(), Some("example.com"));
        assert_eq!(entry_host("http://192.168.1.10:8080").as_deref(), Some("192.168.1.10"));
        assert_eq!(entry_host("{REF:U@I:46C9B1FFBD4ABC4BBB260C6190BAD20C}"), None);
    }

    #[test]
    fn page_hosts_are_normalized() {
        assert_eq!(page_host("WWW.Example.com").as_deref(), Some("example.com"));
        assert_eq!(page_host("accounts.example.com.").as_deref(), Some("accounts.example.com"));
        assert_eq!(page_host(""), None);
    }

    #[test]
    fn web_pages_come_only_from_web_addresses() {
        let page = |host: &str, insecure| Some(WebPage { host: host.into(), insecure });
        assert_eq!(web_page("https://www.Example.com/login?x=1"), page("example.com", false));
        assert_eq!(web_page("HTTP://192.168.1.10:8080/"), page("192.168.1.10", true));
        assert_eq!(web_page("chrome://settings/"), None);
        assert_eq!(web_page("chrome-extension://abcdefghijklmnop/popup.html"), None);
        assert_eq!(web_page("file:///C:/login.html"), None);
        assert_eq!(web_page("example.com"), None);
        assert_eq!(web_page(""), None);
    }

    #[test]
    fn package_names_are_checked() {
        assert!(is_package_name("com.example.app"));
        assert!(is_package_name("io.github.some_user.app2"));
        assert!(!is_package_name("example"));
        assert!(!is_package_name("com..example"));
        assert!(!is_package_name("com.1example"));
        assert!(!is_package_name("com.example/app"));
    }

    #[test]
    fn numbered_fields_are_recognised() {
        assert!(numbered("AndroidApp_1", "AndroidApp"));
        assert!(numbered("URL_12", "URL"));
        assert!(!numbered("URL_", "URL"));
        assert!(!numbered("URL_x", "URL"));
        assert!(!numbered("URLS_1", "URL"));
    }
}
