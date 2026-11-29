//! Tests for passkeys: KeePassXC's field layout, WebAuthn registration and sign-in answers checked
//! with the public key, and which requests are refused. All data and sites here are fake.

mod common;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use common::{fast_kdf, PASSWORD};
use dlock_core::entries::{delete_entry, list_entries};
use dlock_core::merge::merge;
use dlock_core::passkey::{field, matching, passkey_info, register, sign_in, Caller, PasskeyError, TAG};
use dlock_core::vault;
use keepass::db::{fields, Value};
use keepass::Database;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://login.example.com";
const CHALLENGE: &str = "dGVzdC1jaGFsbGVuZ2U";
const USER_ID: &str = "dXNlci0xMjM";

fn create_request(rp_id: &str, algs: &[i64], exclude: &[&str]) -> String {
    serde_json::json!({
        "rp": { "id": rp_id, "name": "Example" },
        "user": { "id": USER_ID, "name": "test@example.com", "displayName": "Test" },
        "challenge": CHALLENGE,
        "pubKeyCredParams": algs.iter().map(|alg| serde_json::json!({ "type": "public-key", "alg": alg })).collect::<Vec<_>>(),
        "excludeCredentials": exclude.iter().map(|id| serde_json::json!({ "type": "public-key", "id": id })).collect::<Vec<_>>(),
        "authenticatorSelection": { "residentKey": "required", "userVerification": "required" },
    })
    .to_string()
}

fn get_request(rp_id: Option<&str>, allow: &[&str]) -> String {
    let mut request = serde_json::json!({
        "challenge": CHALLENGE,
        "allowCredentials": allow.iter().map(|id| serde_json::json!({ "type": "public-key", "id": id })).collect::<Vec<_>>(),
        "userVerification": "required",
    });
    if let Some(rp_id) = rp_id {
        request["rpId"] = Json::from(rp_id);
    }
    request.to_string()
}

fn browser(hash: Option<&[u8]>) -> Caller<'_> {
    Caller { origin: ORIGIN, client_data_hash: hash, user_verified: true }
}

fn b64(value: &Json) -> Vec<u8> {
    B64.decode(value.as_str().expect("text")).expect("base64url")
}

/// A vault with one passkey for example.com; returns it, the entry id and the registration answer.
fn registered() -> (Database, String, Json) {
    let mut db = vault::new_database(&fast_kdf());
    let created = register(&mut db, &create_request("example.com", &[-7, -257], &[]), &browser(Some(&[7; 32])))
        .expect("register");
    let response: Json = serde_json::from_str(&created.response_json).expect("json");
    (db, created.entry_id, response)
}

fn entry<'a>(db: &'a Database, id: &str) -> keepass::db::EntryRef<'a> {
    db.iter_all_entries().find(|e| e.id().to_string() == id).expect("entry")
}

#[test]
fn a_new_passkey_is_stored_like_keepassxc_does() {
    let (db, id, response) = registered();
    let entry = entry(&db, &id);

    assert_eq!(entry.get(fields::TITLE), Some("Example (Passkey)"));
    assert_eq!(entry.get(fields::USERNAME), Some("test@example.com"));
    assert_eq!(entry.get(fields::URL), Some("https://example.com"));
    assert_eq!(entry.tags, [TAG]);
    assert_eq!(entry.get(field::USERNAME), Some("test@example.com"));
    assert_eq!(entry.get(field::RELYING_PARTY), Some("example.com"));
    assert_eq!(entry.get(field::USER_HANDLE), Some(USER_ID));
    assert_eq!(entry.get(field::CREDENTIAL_ID), response["id"].as_str());
    assert_eq!(b64(&response["id"]).len(), 32);
    assert!(entry.get(field::PRIVATE_KEY_PEM).is_some_and(|pem| pem.starts_with("-----BEGIN PRIVATE KEY-----")));
    assert_eq!((entry.get(field::FLAG_BE), entry.get(field::FLAG_BS)), (Some("1"), Some("1")));
    for name in [field::CREDENTIAL_ID, field::PRIVATE_KEY_PEM, field::USER_HANDLE] {
        assert!(entry.fields[name].is_protected(), "{name} is protected");
    }
    for name in [field::USERNAME, field::RELYING_PARTY] {
        assert!(!entry.fields[name].is_protected(), "{name} is plain, like KeePassXC");
    }
    let info = passkey_info(&entry).expect("has a passkey");
    assert_eq!((info.site.as_str(), info.username.as_str(), info.usable), ("example.com", "test@example.com", true));
}

#[test]
fn the_registration_answer_follows_webauthn() {
    let (_, _, response) = registered();
    assert_eq!(response["type"], "public-key");
    assert_eq!(response["rawId"], response["id"]);
    assert_eq!(response["response"]["publicKeyAlgorithm"], -7);
    assert_eq!(b64(&response["response"]["clientDataJSON"]), b"{}", "the browser uses its own client data");

    let auth_data = b64(&response["response"]["authenticatorData"]);
    assert_eq!(&auth_data[..32], Sha256::digest(b"example.com").as_slice());
    assert_eq!(auth_data[32], 0x5d, "UP, UV, BE, BS and AT");
    assert_eq!(&auth_data[33..37], &[0, 0, 0, 0], "counter 0");
    assert_eq!(&auth_data[53..55], &[0, 32], "credential ID length");
    assert_eq!(&auth_data[55..87], b64(&response["id"]).as_slice());
    let cose = &auth_data[87..];
    assert_eq!(&cose[..7], &[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01], "EC2, ES256, P-256");

    let attestation = b64(&response["response"]["attestationObject"]);
    let fmt_none = [0xa3, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e'];
    assert_eq!(&attestation[..10], &fmt_none);
    assert!(attestation.ends_with(&auth_data));

    let key = VerifyingKey::from_public_key_der(&b64(&response["response"]["publicKey"])).expect("SPKI");
    let point = key.to_sec1_point(false);
    assert!(cose.windows(32).any(|w| w == point.x().expect("x").as_slice()));
}

#[test]
fn sign_in_answers_verify_with_the_public_key() {
    let (db, id, created) = registered();
    let key = VerifyingKey::from_public_key_der(&b64(&created["response"]["publicKey"])).expect("SPKI");

    let hash = [9u8; 32];
    let answer: Json =
        serde_json::from_str(&sign_in(&db, &id, &get_request(Some("example.com"), &[]), &browser(Some(&hash))).expect("sign in"))
            .expect("json");
    let auth_data = b64(&answer["response"]["authenticatorData"]);
    assert_eq!(auth_data.len(), 37);
    assert_eq!(auth_data[32], 0x1d, "UP, UV, BE, BS");
    let signature = Signature::from_der(&b64(&answer["response"]["signature"])).expect("DER signature");
    key.verify(&[auth_data, hash.to_vec()].concat(), &signature).expect("valid signature");
    assert_eq!(answer["response"]["userHandle"], USER_ID);
    assert_eq!(answer["id"], created["id"]);

    // Without the browser's hash DLOCK builds the client data itself, and signs its hash.
    let answer: Json =
        serde_json::from_str(&sign_in(&db, &id, &get_request(Some("example.com"), &[]), &browser(None)).expect("sign in"))
            .expect("json");
    let client_data = b64(&answer["response"]["clientDataJSON"]);
    let parsed: Json = serde_json::from_slice(&client_data).expect("client data JSON");
    assert_eq!((parsed["type"].as_str(), parsed["origin"].as_str()), (Some("webauthn.get"), Some(ORIGIN)));
    assert_eq!(parsed["challenge"], CHALLENGE);
    let auth_data = b64(&answer["response"]["authenticatorData"]);
    let signature = Signature::from_der(&b64(&answer["response"]["signature"])).expect("DER");
    let signed = [auth_data, Sha256::digest(&client_data).to_vec()].concat();
    key.verify(&signed, &signature).expect("valid signature");

    // No rpId: the origin's host (login.example.com), which has no passkey here.
    assert_eq!(sign_in(&db, &id, &get_request(None, &[]), &browser(None)), Err(PasskeyError::NotFound));
}

#[test]
fn without_user_verification_the_uv_flag_is_off() {
    let (db, id, _) = registered();
    let caller = Caller { user_verified: false, ..browser(Some(&[1; 32])) };
    let answer: Json =
        serde_json::from_str(&sign_in(&db, &id, &get_request(Some("example.com"), &[]), &caller).expect("sign in")).expect("json");
    assert_eq!(b64(&answer["response"]["authenticatorData"])[32], 0x19);
}

#[test]
fn only_passkeys_for_the_site_and_allowed_ids_are_offered() {
    let (mut db, id, created) = registered();
    let credential = created["id"].as_str().expect("id");
    let request = get_request(Some("example.com"), &[]);

    assert_eq!(matching(&db, &request, ORIGIN).expect("match").len(), 1);
    assert_eq!(matching(&db, &get_request(Some("example.com"), &[credential]), ORIGIN).expect("match").len(), 1);
    assert!(matching(&db, &get_request(Some("example.com"), &["b3RoZXI"]), ORIGIN).expect("match").is_empty());
    assert_eq!(matching(&db, &request, "https://evil.example"), Err(PasskeyError::WrongSite));
    assert_eq!(matching(&db, &request, "http://login.example.com"), Err(PasskeyError::NotHttps));
    assert_eq!(
        sign_in(&db, &id, &get_request(Some("example.com"), &["b3RoZXI"]), &browser(None)),
        Err(PasskeyError::NotFound)
    );

    delete_entry(&mut db, &id).expect("delete");
    assert!(matching(&db, &request, ORIGIN).expect("match").is_empty(), "Recently Deleted isn't used");
    assert_eq!(sign_in(&db, &id, &request, &browser(None)), Err(PasskeyError::NotFound));
}

#[test]
fn bad_or_unsupported_registrations_change_nothing() {
    let (mut db, _, created) = registered();
    let existing = created["id"].as_str().expect("id");
    let count = db.iter_all_entries().count();

    let cases = [
        (create_request("example.com", &[-7], &[existing]), ORIGIN, PasskeyError::AlreadyRegistered),
        (create_request("example.com", &[-257, -8], &[]), ORIGIN, PasskeyError::UnsupportedAlgorithm),
        (create_request("other.com", &[-7], &[]), ORIGIN, PasskeyError::WrongSite),
        (create_request("example.com", &[-7], &[]), "http://example.com", PasskeyError::NotHttps),
        ("{\"rp\":{}}".to_string(), ORIGIN, PasskeyError::BadRequest),
    ];
    for (request, origin, expected) in cases {
        let caller = Caller { origin, client_data_hash: None, user_verified: true };
        assert_eq!(register(&mut db, &request, &caller).err(), Some(expected));
    }
    assert_eq!(db.iter_all_entries().count(), count);
}

#[test]
fn keepassxc_and_strongbox_variants_are_read() {
    let (mut db, id, _) = registered();
    let entry_id = entry(&db, &id).id();
    db.entry_mut(entry_id).expect("entry").edit(|e| {
        e.set(field::GENERATED_USER_ID, Value::protected("c3Ryb25nYm94".to_string()));
        e.set(field::KPXC_USERNAME, Value::unprotected("old@example.com".to_string()));
        e.set(field::FLAG_BE, Value::unprotected("0".to_string()));
        e.fields.remove(field::FLAG_BS);
    });

    let offered = matching(&db, &get_request(Some("example.com"), &["c3Ryb25nYm94"]), ORIGIN).expect("match");
    assert_eq!(offered[0].username, "old@example.com");
    let answer: Json = serde_json::from_str(
        &sign_in(&db, &id, &get_request(Some("example.com"), &[]), &browser(Some(&[1; 32]))).expect("sign in"),
    )
    .expect("json");
    assert_eq!(answer["id"], "c3Ryb25nYm94");
    assert_eq!(b64(&answer["response"]["authenticatorData"])[32], 0x15, "BE off as stored, missing BS = on");
}

#[test]
fn other_key_types_are_shown_but_not_used() {
    let (mut db, id, _) = registered();
    let entry_id = entry(&db, &id).id();
    // An Ed25519 key as KeePassXC writes it (PKCS#8); fake, never used for anything.
    let ed25519 = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----";
    db.entry_mut(entry_id).expect("entry").set(field::PRIVATE_KEY_PEM, Value::protected(ed25519.to_string()));

    assert!(!passkey_info(&entry(&db, &id)).expect("passkey").usable);
    assert_eq!(
        sign_in(&db, &id, &get_request(Some("example.com"), &[]), &browser(None)),
        Err(PasskeyError::UnsupportedKey)
    );
}

#[test]
fn passkeys_survive_saving_and_sync() {
    let (mut laptop, id, _) = registered();
    let mut bytes = Vec::new();
    vault::save(&mut laptop, &mut bytes, PASSWORD).expect("save");
    let reopened = vault::open(&mut &bytes[..], PASSWORD).expect("open");
    assert!(sign_in(&reopened, &id, &get_request(Some("example.com"), &[]), &browser(None)).is_ok());

    let mut phone = vault::open(&mut &bytes[..], PASSWORD).expect("phone copy");
    register(&mut phone, &create_request("shop.example.com", &[-7], &[]), &Caller {
        origin: "https://shop.example.com",
        client_data_hash: None,
        user_verified: true,
    })
    .expect("register on the phone");
    let mut laptop = reopened;
    merge(&mut laptop, &phone).expect("sync");
    let offered = matching(&laptop, &get_request(Some("shop.example.com"), &[]), "https://shop.example.com").expect("match");
    assert_eq!(offered.len(), 1, "the phone's passkey reached the laptop");
    assert_eq!(list_entries(&laptop).len(), 2);
}

/// Writes `target/tmp/dlock-passkey-sample.kdbx` (password `Test123!`) with a passkey made by DLOCK
/// for example.com, to check in KeePassXC (Passkeys show under the entry's attributes). Run with:
/// cargo test -p dlock-core --test passkey -- --ignored write_passkey_sample_vault --nocapture
#[test]
#[ignore]
fn write_passkey_sample_vault() {
    let (mut db, _, _) = registered();
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("dlock-passkey-sample.kdbx");
    let mut bytes = Vec::new();
    vault::save(&mut db, &mut bytes, PASSWORD).expect("save");
    std::fs::write(&path, bytes).expect("write passkey sample");
    println!("Wrote {}", path.display());
}
