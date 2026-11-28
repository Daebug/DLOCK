//! Tests for TOTP codes and `otpauth://` links. All secrets here are fake/public test values.

mod common;

use common::{fast_kdf, PASSWORD};
use dlock_core::totp::{
    entry_otp, has_otp, remove_entry_otp, set_entry_otp, unix_now, Algorithm, OtpError, OtpInfo, OtpSettings,
};
use dlock_core::vault;
use keepass::db::fields;
use keepass::Database;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-fixtures/keepassxc-sample.kdbx");
/// "Hello!\xDE\xAD\xBE\xEF", the key KeePassXC's docs and the fixture use.
const KEY: &str = "JBSWY3DPEHPK3PXP";

fn base32(bytes: &[u8]) -> String {
    totp_rs::Secret::from(bytes.to_vec()).to_base32()
}

fn parse(link: &str) -> OtpSettings {
    OtpSettings::from_otpauth(link).unwrap_or_else(|err| panic!("parse {link}: {err}"))
}

fn parse_err(link: &str) -> OtpError {
    OtpSettings::from_otpauth(link).expect_err(link)
}

/// RFC 6238 Appendix B, with the per-algorithm seeds of erratum 2866: 8 digits, 30 s steps.
#[test]
fn rfc6238_test_vectors() {
    let seeds = [
        (Algorithm::Sha1, &b"12345678901234567890"[..]),
        (Algorithm::Sha256, &b"12345678901234567890123456789012"[..]),
        (Algorithm::Sha512, &b"1234567890123456789012345678901234567890123456789012345678901234"[..]),
    ];
    let vectors: [(u64, [&str; 3]); 6] = [
        (59, ["94287082", "46119246", "90693936"]),
        (1_111_111_109, ["07081804", "68084774", "25091201"]),
        (1_111_111_111, ["14050471", "67062674", "99943326"]),
        (1_234_567_890, ["89005924", "91819424", "93441116"]),
        (2_000_000_000, ["69279037", "90698825", "38618901"]),
        (20_000_000_000, ["65353130", "77737706", "47863826"]),
    ];
    for (column, (algorithm, seed)) in seeds.into_iter().enumerate() {
        let settings = OtpSettings::new(&base32(seed), algorithm, 8, 30, "", "").expect("valid settings");
        for (time, expected) in vectors {
            assert_eq!(settings.code_at(time).code, expected[column], "{algorithm:?} at T={time}");
        }
    }
}

#[test]
fn six_digit_codes_keep_leading_zeros() {
    // The SHA1 RFC value at T=1111111109 is 07081804; its last 6 digits are 081804.
    let settings = OtpSettings::new(&base32(b"12345678901234567890"), Algorithm::Sha1, 6, 30, "", "").unwrap();
    assert_eq!(settings.code_at(1_111_111_109).code, "081804");
}

#[test]
fn codes_are_valid_until_the_next_period() {
    let settings = OtpSettings::from_setup_key(KEY, "", "").unwrap();
    assert_eq!(settings.code_at(0).valid_until, 30);
    assert_eq!(settings.code_at(29).valid_until, 30);
    assert_eq!(settings.code_at(30).valid_until, 60);
    assert_eq!(settings.code_at(59).period, 30);
    let minute = OtpSettings::new(KEY, Algorithm::Sha1, 6, 60, "", "").unwrap();
    assert_eq!(minute.code_at(1_000).valid_until, 1_020);
    assert_eq!(settings.code_at(0).code, settings.code_at(29).code);
    assert_ne!(settings.code_at(29).code, settings.code_at(30).code);
}

#[test]
fn reads_keepassxc_link_with_padded_secret() {
    // KeePassXC 2.8 layout: literal ':' separator, padded secret written as %3D, no algorithm.
    let settings = parse("otpauth://totp/Example%202FA:test%40example.com?secret=JBSWY3DPEHPK3PXP%3D%3D%3D%3D&period=30&digits=6&issuer=Example%202FA");
    assert_eq!(
        settings.info(),
        OtpInfo {
            issuer: "Example 2FA".into(),
            account: "test@example.com".into(),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
        }
    );
    assert_eq!(settings.code_at(59).code, OtpSettings::from_setup_key(KEY, "", "").unwrap().code_at(59).code);
}

#[test]
fn reads_keepassdx_link_with_encoded_separator() {
    let settings = parse(
        "otpauth://totp/Example%3Atest%40example.com?secret=JBSWY3DPEHPK3PXP&period=60&digits=8&issuer=Example&algorithm=SHA256",
    );
    let info = settings.info();
    assert_eq!((info.issuer.as_str(), info.account.as_str()), ("Example", "test@example.com"));
    assert_eq!((info.algorithm, info.digits, info.period), (Algorithm::Sha256, 8, 60));
}

#[test]
fn missing_settings_use_the_standard_values() {
    let info = parse("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP").info();
    assert_eq!((info.algorithm, info.digits, info.period), (Algorithm::Sha1, 6, 30));
    assert_eq!((info.issuer.as_str(), info.account.as_str()), ("", "alice"));
}

#[test]
fn issuer_parameter_wins_over_label() {
    let info = parse("otpauth://totp/Old:alice?secret=JBSWY3DPEHPK3PXP&issuer=New").info();
    assert_eq!((info.issuer.as_str(), info.account.as_str()), ("New", "alice"));

    let info = parse("otpauth://totp/Label:alice?secret=JBSWY3DPEHPK3PXP").info();
    assert_eq!(info.issuer, "Label");

    // An empty issuer parameter doesn't erase the label's issuer.
    let info = parse("otpauth://totp/Label:alice?secret=JBSWY3DPEHPK3PXP&issuer=").info();
    assert_eq!(info.issuer, "Label");
}

#[test]
fn label_spaces_after_separator_are_trimmed() {
    // The Key Uri Format allows optional %20 after the colon.
    let info = parse("otpauth://totp/ACME%20Co:%20%20john@example.com?secret=JBSWY3DPEHPK3PXP").info();
    assert_eq!((info.issuer.as_str(), info.account.as_str()), ("ACME Co", "john@example.com"));
}

#[test]
fn secrets_are_read_leniently() {
    let expected = OtpSettings::from_setup_key(KEY, "", "").unwrap().code_at(1_000).code;
    for key in ["jbswy3dpehpk3pxp", "JBSW Y3DP EHPK 3PXP", " jbsw-y3dp-ehpk-3pxp ", "JBSWY3DPEHPK3PXP======"] {
        let code = OtpSettings::from_setup_key(key, "", "").unwrap_or_else(|err| panic!("{key}: {err}"));
        assert_eq!(code.code_at(1_000).code, expected, "{key}");
    }
    let link = parse("otpauth://totp/a?secret=jbsw+y3dp%20ehpk3pxp");
    assert_eq!(link.code_at(1_000).code, expected);
}

#[test]
fn algorithm_names_are_case_insensitive() {
    for (name, algorithm) in [
        ("sha1", Algorithm::Sha1),
        ("Sha256", Algorithm::Sha256),
        ("HMAC-SHA-256", Algorithm::Sha256),
        ("sha-512", Algorithm::Sha512),
    ] {
        let link = format!("otpauth://totp/a?secret={KEY}&algorithm={name}");
        assert_eq!(parse(&link).info().algorithm, algorithm, "{name}");
    }
}

#[test]
fn rejects_what_it_cannot_generate() {
    let cases = [
        ("https://example.com/?secret=JBSWY3DPEHPK3PXP", OtpError::NotOtpauth),
        ("not a link", OtpError::NotOtpauth),
        ("otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP&counter=1", OtpError::Unsupported),
        ("otpauth://steam/a?secret=JBSWY3DPEHPK3PXP", OtpError::Unsupported),
        ("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&encoder=steam", OtpError::Unsupported),
        ("otpauth://totp/a?issuer=x", OtpError::MissingSecret),
        ("otpauth://totp/a?secret=", OtpError::InvalidSecret),
        ("otpauth://totp/a?secret=JBSWY3DP1HPK3PXP", OtpError::InvalidSecret),
        ("otpauth://totp/a?secret=JBSWY3DPE", OtpError::InvalidSecret),
        ("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=5", OtpError::InvalidDigits),
        ("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=9", OtpError::InvalidDigits),
        ("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=six", OtpError::InvalidDigits),
        ("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=0", OtpError::InvalidPeriod),
        ("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=86401", OtpError::InvalidPeriod),
        ("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=MD5", OtpError::InvalidAlgorithm),
    ];
    for (link, expected) in cases {
        assert_eq!(parse_err(link), expected, "{link}");
    }
}

#[test]
fn error_messages_never_contain_the_secret() {
    for link in [
        "otpauth://totp/a?secret=SECRETKEY1",
        "otpauth://hotp/a?secret=SECRETKEYAB",
        "otpauth://totp/a?secret=SECRETKEYAB&digits=4",
    ] {
        let message = parse_err(link).to_string();
        assert!(!message.contains("SECRETKEY"), "{message}");
    }
}

#[test]
fn debug_output_hides_the_secret() {
    let settings = OtpSettings::from_setup_key(KEY, "Example", "alice").unwrap();
    let debug = format!("{settings:?}");
    assert!(!debug.contains(KEY) && !debug.contains("Hello"), "{debug}");
}

#[test]
fn writes_keepassxc_layout() {
    let settings = OtpSettings::from_setup_key("jbsw y3dp ehpk 3pxp", "Example 2FA", "test@example.com").unwrap();
    assert_eq!(
        settings.to_otpauth(),
        "otpauth://totp/Example%202FA:test%40example.com?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=Example%202FA"
    );

    let sha512 = OtpSettings::new(KEY, Algorithm::Sha512, 8, 60, "", "alice").unwrap();
    assert_eq!(
        sha512.to_otpauth(),
        "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&period=60&digits=8&algorithm=SHA512"
    );
}

#[test]
fn written_links_read_back_the_same() {
    let cases = [
        ("Example", "alice@example.com", Algorithm::Sha1, 6, 30),
        ("Café ✓ & Co", "名前 + space", Algorithm::Sha256, 7, 45),
        ("A:B", "c:d", Algorithm::Sha512, 8, 86_400),
        ("", "", Algorithm::Sha1, 6, 1),
        ("", "c:d", Algorithm::Sha1, 6, 30),
    ];
    for (issuer, account, algorithm, digits, period) in cases {
        let original = OtpSettings::new(KEY, algorithm, digits, period, issuer, account).unwrap();
        let reread = parse(&original.to_otpauth());
        assert_eq!(reread.info(), original.info(), "{issuer} / {account}");
        assert_eq!(reread.code_at(1_234).code, original.code_at(1_234).code);
    }
}

#[test]
fn unix_now_reads_the_device_clock() {
    let now = unix_now().unwrap();
    // 2026-01-01 or later; a broken clock would give something tiny.
    assert!(now >= 1_767_225_600, "{now}");
    let code = OtpSettings::from_setup_key(KEY, "", "").unwrap().code_at(now);
    assert_eq!(code.code.len(), 6);
    assert!(code.valid_until > now && code.valid_until <= now + 30);
}

#[test]
fn reads_the_keepassxc_fixture_entry() {
    let bytes = std::fs::read(FIXTURE).expect("read KeePassXC fixture");
    let db = vault::open(&mut &bytes[..], PASSWORD).expect("open KeePassXC fixture");
    let entry = db
        .iter_all_entries()
        .find(|entry| entry.get(fields::TITLE) == Some("Example 2FA"))
        .expect("fixture entry \"Example 2FA\"");
    assert!(entry.fields[fields::OTP].is_protected(), "KeePassXC stores otp protected");

    let settings = entry_otp(&entry).expect("has 2FA").expect("readable 2FA");
    let info = settings.info();
    assert_eq!((info.algorithm, info.digits, info.period), (Algorithm::Sha1, 6, 30));
    assert!(settings.to_otpauth().contains(&format!("secret={KEY}&")));
    assert_eq!(
        settings.code_at(1_000_000).code,
        OtpSettings::from_setup_key(KEY, "", "").unwrap().code_at(1_000_000).code
    );

    let login = db
        .iter_all_entries()
        .find(|entry| entry.get(fields::TITLE) == Some("Example Login"))
        .expect("fixture entry \"Example Login\"");
    assert!(entry_otp(&login).is_none());
}

#[test]
fn unreadable_otp_field_is_an_error_and_blank_is_none() {
    let mut db = vault::new_database(&fast_kdf());
    let mut root = db.root_mut();
    let mut entry = root.add_entry();
    // KeeOtp's format, which KeePassXC can read but DLOCK can't.
    entry.set_protected(fields::OTP, "key=JBSWY3DPEHPK3PXP&size=6&step=30");
    assert_eq!(entry_otp(&entry).map(|result| result.err()), Some(Some(OtpError::NotOtpauth)));

    assert!(has_otp(&entry));

    entry.set_protected(fields::OTP, "  ");
    assert!(entry_otp(&entry).is_none());
    assert!(!has_otp(&entry));
}

#[test]
fn set_and_remove_survive_save_and_reopen() {
    let mut db = vault::new_database(&fast_kdf());
    let id = {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, "Example");
        entry.set_protected("TOTP Seed", "OLDOLDOLDOLDOLDO");
        entry.set_unprotected("TOTP Settings", "30;6");
        entry.set_unprotected("TimeOtp-Secret-Base32", KEY);
        let settings = OtpSettings::from_setup_key(KEY, "Example", "alice").unwrap();
        set_entry_otp(&mut entry, &settings);
        entry.id()
    };

    let reopened = save_and_reopen(&mut db);
    let entry = reopened.entry(id).expect("entry kept");
    assert!(entry.fields[fields::OTP].is_protected());
    assert!(!entry.fields.contains_key("TOTP Seed") && !entry.fields.contains_key("TOTP Settings"));
    assert!(entry.fields.contains_key("TimeOtp-Secret-Base32"), "KeePass 2 fields are left alone");
    let settings = entry_otp(&entry).unwrap().unwrap();
    assert_eq!((settings.info().issuer.as_str(), settings.info().account.as_str()), ("Example", "alice"));

    let mut db = reopened;
    remove_entry_otp(&mut db.entry_mut(id).unwrap());
    let reopened = save_and_reopen(&mut db);
    assert!(entry_otp(&reopened.entry(id).unwrap()).is_none());
}

fn save_and_reopen(db: &mut Database) -> Database {
    let mut bytes = Vec::new();
    vault::save(db, &mut bytes, PASSWORD).expect("save");
    vault::open(&mut &bytes[..], PASSWORD).expect("reopen")
}

#[test]
fn same_codes_ignores_names_but_not_settings() {
    let base = parse("otpauth://totp/Example:test@example.com?secret=JBSWY3DPEHPK3PXP");
    let renamed = parse("otpauth://totp/Other?secret=jbsw%20y3dp%20ehpk%203pxp&issuer=Other");
    assert!(base.same_codes(&renamed));
    for other in [
        "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=60",
    ] {
        assert!(!base.same_codes(&parse(other)), "{other}");
    }
}
