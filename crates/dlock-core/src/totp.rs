//! Two-factor codes (TOTP, RFC 6238) stored the KeePassXC way: an `otpauth://` link in the
//! entry's protected `otp` field. KeePassXC and KeePassDX both read and write that field.
//!
//! Links are parsed here rather than by totp-rs, because KeePassXC writes padded secrets that
//! totp-rs's own parser rejects; totp-rs only computes the codes. Secrets never leave this module
//! except inside the `otp` field: the UI gets [`OtpInfo`] and [`OtpCode`], which hold no secret.

use std::time::{SystemTime, UNIX_EPOCH};

use keepass::db::{Entry, Value, fields};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::Serialize;
use totp_rs::{Builder, Secret};
use url::Url;

pub const DEFAULT_DIGITS: u8 = 6;
pub const DEFAULT_PERIOD: u64 = 30;
/// Longest period accepted (one day), the same limit as KeePassXC.
const MAX_PERIOD: u64 = 86_400;
/// KeePassXC's older TOTP fields. It reads them before `otp`, so they're removed whenever DLOCK
/// writes or removes `otp` (as KeePassXC does).
const LEGACY_FIELDS: [&str; 2] = ["TOTP Seed", "TOTP Settings"];
/// Characters percent-encoded in names: everything except RFC 3986's unreserved characters, the
/// same set KeePassXC encodes.
const NAME_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    /// Reads `SHA1`, `sha256`, `HMAC-SHA-512` and similar spellings (KeePassXC and KeePassDX
    /// accept all of these).
    fn parse(name: &str) -> Option<Self> {
        let name: String = name
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_uppercase())
            .collect();
        match name.strip_prefix("HMAC").unwrap_or(&name) {
            "SHA1" => Some(Self::Sha1),
            "SHA256" => Some(Self::Sha256),
            "SHA512" => Some(Self::Sha512),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    fn to_totp_rs(self) -> totp_rs::Algorithm {
        match self {
            Self::Sha1 => totp_rs::Algorithm::SHA1,
            Self::Sha256 => totp_rs::Algorithm::SHA256,
            Self::Sha512 => totp_rs::Algorithm::SHA512,
        }
    }
}

/// Problems with a setup key or `otpauth://` link. Messages never contain the input, so they can't
/// leak a secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OtpError {
    #[error("not an otpauth:// link")]
    NotOtpauth,
    #[error("only time-based codes (TOTP) are supported")]
    Unsupported,
    #[error("the link has no secret key")]
    MissingSecret,
    #[error("the setup key is not valid (it uses the letters A–Z and the digits 2–7)")]
    InvalidSecret,
    #[error("codes must have 6 to 8 digits")]
    InvalidDigits,
    #[error("the code period must be 1 to 86400 seconds")]
    InvalidPeriod,
    #[error("unsupported algorithm (use SHA1, SHA256 or SHA512)")]
    InvalidAlgorithm,
    #[error("the device clock is set before 1970")]
    Clock,
}

/// A complete TOTP setup. `Debug` is safe: totp-rs prints the secret as `REDACTED`, and it wipes
/// the secret from memory when dropped.
#[derive(Debug, Clone)]
pub struct OtpSettings {
    secret: Secret,
    algorithm: Algorithm,
    digits: u8,
    period: u64,
    issuer: String,
    account: String,
}

/// What the UI may know about an entry's 2FA: everything except the secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpInfo {
    pub issuer: String,
    pub account: String,
    pub algorithm: Algorithm,
    pub digits: u8,
    pub period: u64,
}

/// A code and when it's replaced. The UI counts down to `valid_until` with its own clock, so the
/// time a request takes doesn't make the countdown late.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpCode {
    pub code: String,
    /// Seconds each code lasts.
    pub period: u64,
    /// Unix time in seconds at which the next code starts.
    pub valid_until: u64,
}

impl OtpSettings {
    /// Checks the settings and decodes the Base32 `secret` (spaces, dashes, `=` padding and
    /// lowercase are accepted, as in KeePassXC).
    pub fn new(
        secret: &str,
        algorithm: Algorithm,
        digits: u8,
        period: u64,
        issuer: &str,
        account: &str,
    ) -> Result<Self, OtpError> {
        if !(6..=8).contains(&digits) {
            return Err(OtpError::InvalidDigits);
        }
        if !(1..=MAX_PERIOD).contains(&period) {
            return Err(OtpError::InvalidPeriod);
        }
        Ok(Self {
            secret: decode_secret(secret)?,
            algorithm,
            digits,
            period,
            issuer: issuer.trim().to_string(),
            account: account.trim().to_string(),
        })
    }

    /// A setup key typed by hand, with the standard settings (6 digits, 30 seconds, SHA1).
    pub fn from_setup_key(key: &str, issuer: &str, account: &str) -> Result<Self, OtpError> {
        Self::new(key, Algorithm::Sha1, DEFAULT_DIGITS, DEFAULT_PERIOD, issuer, account)
    }

    /// Reads an `otpauth://totp/…` link as KeePassXC, KeePassDX and websites write them. Missing
    /// settings get the standard values; the `issuer` parameter wins over the label's issuer.
    pub fn from_otpauth(link: &str) -> Result<Self, OtpError> {
        let url = Url::parse(link.trim()).map_err(|_| OtpError::NotOtpauth)?;
        if url.scheme() != "otpauth" {
            return Err(OtpError::NotOtpauth);
        }
        match url.host_str() {
            Some(kind) if kind.eq_ignore_ascii_case("totp") => {}
            Some(_) => return Err(OtpError::Unsupported),
            None => return Err(OtpError::NotOtpauth),
        }

        let (label_issuer, account) = split_label(url.path().trim_start_matches('/'));
        let mut secret = None;
        let mut issuer = None;
        let mut algorithm = Algorithm::Sha1;
        let mut digits = DEFAULT_DIGITS;
        let mut period = DEFAULT_PERIOD;
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "secret" => secret = Some(value),
                "issuer" if !value.trim().is_empty() => issuer = Some(value),
                "algorithm" => algorithm = Algorithm::parse(&value).ok_or(OtpError::InvalidAlgorithm)?,
                "digits" => digits = value.trim().parse().map_err(|_| OtpError::InvalidDigits)?,
                "period" => period = value.trim().parse().map_err(|_| OtpError::InvalidPeriod)?,
                // Steam codes use letters and a different length; not supported.
                "encoder" if value.eq_ignore_ascii_case("steam") => return Err(OtpError::Unsupported),
                _ => {}
            }
        }

        let secret = secret.ok_or(OtpError::MissingSecret)?;
        let issuer = issuer.as_deref().unwrap_or(&label_issuer);
        Self::new(&secret, algorithm, digits, period, issuer, &account)
    }

    /// The link to store in the `otp` field, in KeePassXC's layout:
    /// `otpauth://totp/<issuer>:<account>?secret=…&period=…&digits=…&issuer=…`, plus `algorithm`
    /// when it isn't SHA1. The secret is unpadded uppercase Base32 (the Key Uri Format's advice);
    /// names are percent-encoded, with `%20` for spaces because KeePassXC doesn't read `+` as one.
    pub fn to_otpauth(&self) -> String {
        let account = encode(&self.account);
        // A literal ':' separates issuer and account. Without an issuer it's left out, unless the
        // account itself contains ':' (its encoded `%3A` would otherwise be read as the separator).
        let label = if self.issuer.is_empty() && !self.account.contains(':') {
            account
        } else {
            format!("{}:{account}", encode(&self.issuer))
        };
        let mut link = format!(
            "otpauth://totp/{label}?secret={}&period={}&digits={}",
            self.secret.to_base32(),
            self.period,
            self.digits
        );
        if !self.issuer.is_empty() {
            link.push_str(&format!("&issuer={}", encode(&self.issuer)));
        }
        if self.algorithm != Algorithm::Sha1 {
            link.push_str(&format!("&algorithm={}", self.algorithm.as_str()));
        }
        link
    }

    pub fn info(&self) -> OtpInfo {
        OtpInfo {
            issuer: self.issuer.clone(),
            account: self.account.clone(),
            algorithm: self.algorithm,
            digits: self.digits,
            period: self.period,
        }
    }

    /// Whether both give the same codes: same secret, algorithm, digits and period (the issuer and
    /// account names may differ).
    pub fn same_codes(&self, other: &Self) -> bool {
        self.secret.as_bytes() == other.secret.as_bytes()
            && self.algorithm == other.algorithm
            && self.digits == other.digits
            && self.period == other.period
    }

    /// The code for a Unix time in seconds.
    pub fn code_at(&self, unix_seconds: u64) -> OtpCode {
        // `build_noncompliant` skips totp-rs's 128-bit minimum: many sites still hand out 80-bit
        // keys (KeePassXC accepts them too). Digits and period were checked in `new`, so code
        // generation can't panic.
        let totp = Builder::new()
            .with_algorithm(self.algorithm.to_totp_rs())
            .with_digits(self.digits)
            .with_step_duration(self.period)
            .with_secret(self.secret.clone())
            .build_noncompliant();
        OtpCode {
            code: totp.generate(unix_seconds).to_string(),
            period: self.period,
            valid_until: totp.next_step(unix_seconds),
        }
    }
}

/// The device clock as Unix time in seconds, for [`OtpSettings::code_at`].
pub fn unix_now() -> Result<u64, OtpError> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| OtpError::Clock)?;
    Ok(now.as_secs())
}

/// Whether the entry has something in its `otp` field (readable or not).
pub fn has_otp(entry: &Entry) -> bool {
    entry.get(fields::OTP).is_some_and(|text| !text.trim().is_empty())
}

/// The entry's 2FA from its `otp` field: `None` if it has none, an error if the field holds
/// something DLOCK can't read (e.g. a Steam or HOTP setup).
pub fn entry_otp(entry: &Entry) -> Option<Result<OtpSettings, OtpError>> {
    has_otp(entry).then(|| OtpSettings::from_otpauth(entry.get(fields::OTP).unwrap_or_default()))
}

/// Stores `settings` in the entry's protected `otp` field and removes KeePassXC's legacy TOTP
/// fields, which would otherwise take priority in KeePassXC.
pub fn set_entry_otp(entry: &mut Entry, settings: &OtpSettings) {
    entry.set(fields::OTP, Value::protected(settings.to_otpauth()));
    for name in LEGACY_FIELDS {
        entry.fields.remove(name);
    }
}

/// Removes the entry's 2FA (the `otp` field and the legacy fields), as KeePassXC does.
pub fn remove_entry_otp(entry: &mut Entry) {
    entry.fields.remove(fields::OTP);
    for name in LEGACY_FIELDS {
        entry.fields.remove(name);
    }
}

/// Removes the separators people type or paste with keys (spaces, dashes, `=` padding), then
/// decodes the Base32 text.
fn decode_secret(text: &str) -> Result<Secret, OtpError> {
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    // Base32 text can't be 1, 3 or 6 characters past a multiple of 8: those lengths mean a
    // character is missing or extra (KeePassXC rejects them too).
    if cleaned.is_empty() || matches!(cleaned.len() % 8, 1 | 3 | 6) {
        return Err(OtpError::InvalidSecret);
    }
    let secret = Secret::try_from_base32(&cleaned).map_err(|_| OtpError::InvalidSecret)?;
    if secret.as_bytes().is_empty() {
        return Err(OtpError::InvalidSecret);
    }
    Ok(secret)
}

/// Splits a raw (still percent-encoded) label into issuer and account. The separator is the first
/// literal `:`; KeePassDX encodes it as `%3A`, so without a literal one the decoded label is split
/// instead. A label without a separator is just the account.
fn split_label(raw: &str) -> (String, String) {
    let (issuer, account) = match raw.split_once(':') {
        Some((issuer, account)) => (decode(issuer), decode(account)),
        None => {
            let label = decode(raw);
            match label.split_once(':') {
                Some((issuer, account)) => (issuer.to_string(), account.to_string()),
                None => (String::new(), label),
            }
        }
    };
    (issuer.trim().to_string(), account.trim().to_string())
}

fn decode(text: &str) -> String {
    percent_decode_str(text).decode_utf8_lossy().into_owned()
}

fn encode(text: &str) -> String {
    utf8_percent_encode(text, NAME_ENCODE_SET).to_string()
}
