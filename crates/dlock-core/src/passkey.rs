//! Passkeys (WebAuthn), stored the way KeePassXC stores them so KeePassXC and KeePassDX can use
//! passkeys made in DLOCK and the other way round: custom fields `KPEX_PASSKEY_*` on the entry, the
//! private key as PKCS#8 PEM, the credential ID and user handle as base64url without padding.
//!
//! Only ES256 (ECDSA P-256 with SHA-256) is created and used; passkeys of other kinds made by
//! KeePassXC are recognised but not usable here. Attestation is "none", the signature counter
//! always 0 (like KeePassXC; passkeys are synced, so a counter can't be kept consistent).
//!
//! The Android side passes in the WebAuthn request JSON, the caller's verified web origin and the
//! browser's client-data hash; everything secret (private keys) stays in Rust.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use keepass::Database;
use keepass::db::{EntryRef, Value, fields};
use p256::ecdsa::signature::Signer;
use p256::elliptic_curve::Generate;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rand::TryRng;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::entries;

/// KeePassXC's passkey field names (`src/core/EntryAttributes.cpp`).
pub mod field {
    pub const USERNAME: &str = "KPEX_PASSKEY_USERNAME";
    pub const CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
    pub const PRIVATE_KEY_PEM: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
    pub const RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";
    pub const USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
    pub const FLAG_BE: &str = "KPEX_PASSKEY_FLAG_BE";
    pub const FLAG_BS: &str = "KPEX_PASSKEY_FLAG_BS";
    /// Older StrongBox field read by KeePassXC instead of [`CREDENTIAL_ID`] when present.
    pub const GENERATED_USER_ID: &str = "KPEX_PASSKEY_GENERATED_USER_ID";
    /// Older StrongBox field read by KeePassXC instead of [`USERNAME`] when present.
    pub const KPXC_USERNAME: &str = "KPXC_PASSKEY_USERNAME";
    /// Every field name starting with this marks an entry with a passkey (KeePassXC's rule).
    pub const PREFIX: &str = "KPEX_PASSKEY";
}

/// The tag KeePassXC and KeePassDX give passkey entries.
pub const TAG: &str = "Passkey";
/// COSE algorithm number of ES256.
const ES256: i64 = -7;
/// Random bytes in a new credential ID (KeePassXC's length).
const CREDENTIAL_ID_BYTES: usize = 32;
/// DLOCK's authenticator model ID: all zeros, i.e. not identified (attestation is "none" anyway).
const AAGUID: [u8; 16] = [0; 16];

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasskeyError {
    #[error("the website's passkey request couldn't be read")]
    BadRequest,
    #[error("passkeys only work on secure (https) websites")]
    NotHttps,
    #[error("the website asked for a passkey of another website")]
    WrongSite,
    #[error("this website needs a kind of passkey DLOCK can't make (only ES256)")]
    UnsupportedAlgorithm,
    #[error("you already have a passkey for this account in DLOCK")]
    AlreadyRegistered,
    #[error("the passkey doesn't exist or isn't for this website")]
    NotFound,
    #[error("this passkey was made with a key type DLOCK can't use yet; use KeePassXC for it")]
    UnsupportedKey,
    #[error("the device's random source failed")]
    Random,
}

/// The verified caller of a passkey request (from Android's Credential Manager).
pub struct Caller<'a> {
    /// The web origin the privileged browser reported, e.g. `https://example.com`.
    pub origin: &'a str,
    /// SHA-256 of the browser's own clientDataJSON, if it sent one (Chrome does).
    pub client_data_hash: Option<&'a [u8]>,
    /// The user confirmed with their fingerprint (or screen lock) for this request.
    pub user_verified: bool,
}

/// A passkey offered for a sign-in request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyMatch {
    pub entry_id: String,
    pub title: String,
    pub username: String,
}

/// What entry details show about an entry's passkey (nothing secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyInfo {
    pub site: String,
    pub username: String,
    /// DLOCK can sign in with it (an ES256 key).
    pub usable: bool,
}

/// A new passkey: the entry that holds it and the answer for the website.
pub struct Registered {
    pub entry_id: String,
    pub response_json: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreationOptions {
    rp: RelyingParty,
    user: User,
    challenge: String,
    #[serde(default)]
    pub_key_cred_params: Vec<CredentialParameter>,
    #[serde(default)]
    exclude_credentials: Vec<CredentialDescriptor>,
}

#[derive(Deserialize)]
struct RelyingParty {
    id: Option<String>,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct User {
    id: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct CredentialParameter {
    alg: i64,
}

#[derive(Deserialize)]
struct CredentialDescriptor {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RequestOptions {
    challenge: String,
    rp_id: Option<String>,
    #[serde(default)]
    allow_credentials: Vec<CredentialDescriptor>,
}

/// Whether the entry holds a passkey (any `KPEX_PASSKEY…` field).
pub fn has_passkey(entry: &EntryRef<'_>) -> bool {
    entry.fields.keys().any(|name| name.starts_with(field::PREFIX))
}

/// The entry's passkey as entry details show it, if it has one.
pub fn passkey_info(entry: &EntryRef<'_>) -> Option<PasskeyInfo> {
    if !has_passkey(entry) {
        return None;
    }
    Some(PasskeyInfo {
        site: text(entry, field::RELYING_PARTY),
        username: username(entry),
        usable: signing_key(entry).is_ok(),
    })
}

/// Creates a passkey for the website's registration request (WebAuthn
/// `PublicKeyCredentialCreationOptionsJSON`) in a new entry, and returns the registration response
/// JSON for the browser. Changes the vault only on success.
pub fn register(db: &mut Database, request_json: &str, caller: &Caller<'_>) -> Result<Registered, PasskeyError> {
    let request: CreationOptions = serde_json::from_str(request_json).map_err(|_| PasskeyError::BadRequest)?;
    let rp_id = checked_rp_id(request.rp.id.as_deref(), caller.origin)?;
    if !request.pub_key_cred_params.is_empty() && !request.pub_key_cred_params.iter().any(|p| p.alg == ES256) {
        return Err(PasskeyError::UnsupportedAlgorithm);
    }
    let user_handle = B64.decode(request.user.id.trim_end_matches('=')).map_err(|_| PasskeyError::BadRequest)?;
    B64.decode(request.challenge.trim_end_matches('=')).map_err(|_| PasskeyError::BadRequest)?;
    let excluded: Vec<&str> = request.exclude_credentials.iter().map(|d| d.id.trim_end_matches('=')).collect();
    if entries::live_entries(db).any(|entry| {
        has_passkey(&entry) && text(&entry, field::RELYING_PARTY) == rp_id && excluded.contains(&credential_id(&entry).as_str())
    }) {
        return Err(PasskeyError::AlreadyRegistered);
    }

    let mut credential_id = [0u8; CREDENTIAL_ID_BYTES];
    SysRng.try_fill_bytes(&mut credential_id).map_err(|_| PasskeyError::Random)?;
    let key = SigningKey::try_generate_from_rng(&mut SysRng).map_err(|_| PasskeyError::Random)?;
    let pem = key.to_pkcs8_pem(LineEnding::LF).map_err(|_| PasskeyError::Random)?;
    let public_der = key.verifying_key().to_public_key_der().map_err(|_| PasskeyError::Random)?;

    let flags = FLAG_UP | uv(caller) | FLAG_BE | FLAG_BS | FLAG_AT;
    let auth_data = authenticator_data(&rp_id, flags, Some((&credential_id, key.verifying_key())));
    let (client_data_json, _) = client_data(caller, "webauthn.create", &request.challenge);
    let attestation = cbor_map(&[
        (cbor_text("fmt"), cbor_text("none")),
        (cbor_text("attStmt"), cbor_map(&[])),
        (cbor_text("authData"), cbor_bytes(&auth_data)),
    ]);

    let title = if request.rp.name.trim().is_empty() { rp_id.clone() } else { request.rp.name.trim().to_string() };
    let mut root = db.root_mut();
    let mut entry = root.add_entry();
    entry.set(fields::TITLE, Value::unprotected(format!("{title} (Passkey)")));
    entry.set(fields::USERNAME, Value::unprotected(request.user.name.clone()));
    entry.set(fields::URL, Value::unprotected(format!("https://{rp_id}")));
    entry.set(fields::PASSWORD, Value::protected(String::new()));
    entry.set(field::USERNAME, Value::unprotected(request.user.name.clone()));
    entry.set(field::CREDENTIAL_ID, Value::protected(B64.encode(credential_id)));
    entry.set(field::PRIVATE_KEY_PEM, Value::protected(pem.to_string()));
    entry.set(field::RELYING_PARTY, Value::unprotected(rp_id));
    entry.set(field::USER_HANDLE, Value::protected(B64.encode(user_handle)));
    entry.set(field::FLAG_BE, Value::unprotected("1".to_string()));
    entry.set(field::FLAG_BS, Value::unprotected("1".to_string()));
    entry.tags = vec![TAG.to_string()];
    let entry_id = entry.id().to_string();

    let id = B64.encode(credential_id);
    let response = json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": B64.encode(client_data_json),
            "attestationObject": B64.encode(attestation),
            "transports": ["internal", "hybrid"],
            "authenticatorData": B64.encode(&auth_data),
            "publicKeyAlgorithm": ES256,
            "publicKey": B64.encode(public_der.as_bytes()),
        },
        "clientExtensionResults": { "credProps": { "rk": true } },
    });
    Ok(Registered { entry_id, response_json: response.to_string() })
}

/// The passkeys (outside the Recycle Bin) that can answer a sign-in request (WebAuthn
/// `PublicKeyCredentialRequestOptionsJSON`) from `origin`.
pub fn matching(db: &Database, request_json: &str, origin: &str) -> Result<Vec<PasskeyMatch>, PasskeyError> {
    let request: RequestOptions = serde_json::from_str(request_json).map_err(|_| PasskeyError::BadRequest)?;
    let rp_id = checked_rp_id(request.rp_id.as_deref(), origin)?;
    Ok(entries::live_entries(db)
        .filter(|entry| answers(entry, &rp_id, &request))
        .map(|entry| PasskeyMatch {
            entry_id: entry.id().to_string(),
            title: text(&entry, fields::TITLE),
            username: username(&entry),
        })
        .collect())
}

/// Signs in with the passkey in `entry_id`: returns the assertion response JSON for the browser.
pub fn sign_in(db: &Database, entry_id: &str, request_json: &str, caller: &Caller<'_>) -> Result<String, PasskeyError> {
    let request: RequestOptions = serde_json::from_str(request_json).map_err(|_| PasskeyError::BadRequest)?;
    B64.decode(request.challenge.trim_end_matches('=')).map_err(|_| PasskeyError::BadRequest)?;
    let rp_id = checked_rp_id(request.rp_id.as_deref(), caller.origin)?;
    let entry = entries::live_entries(db)
        .find(|entry| entry.id().to_string() == entry_id)
        .filter(|entry| answers(entry, &rp_id, &request))
        .ok_or(PasskeyError::NotFound)?;
    let key = signing_key(&entry)?;

    let mut flags = FLAG_UP | uv(caller);
    if flag_set(&entry, field::FLAG_BE) {
        flags |= FLAG_BE;
    }
    if flag_set(&entry, field::FLAG_BS) {
        flags |= FLAG_BS;
    }
    let auth_data = authenticator_data(&rp_id, flags, None);
    let (client_data_json, client_data_hash) = client_data(caller, "webauthn.get", &request.challenge);
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&client_data_hash);
    let signature: Signature = key.sign(&signed);

    let id = credential_id(&entry);
    let response = json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": B64.encode(client_data_json),
            "authenticatorData": B64.encode(&auth_data),
            "signature": B64.encode(signature.to_der().as_bytes()),
            "userHandle": text(&entry, field::USER_HANDLE).trim_end_matches('='),
        },
        "clientExtensionResults": {},
    });
    Ok(response.to_string())
}

/// The relying party ID: the request's, or the origin's host if it has none. The origin must be
/// https and its host must be the ID or a subdomain of it (a site can't ask for another site's
/// passkey).
fn checked_rp_id(requested: Option<&str>, origin: &str) -> Result<String, PasskeyError> {
    let url = url::Url::parse(origin).map_err(|_| PasskeyError::NotHttps)?;
    if url.scheme() != "https" {
        return Err(PasskeyError::NotHttps);
    }
    let host = url.host_str().ok_or(PasskeyError::NotHttps)?.to_ascii_lowercase();
    let rp_id = requested.map_or_else(|| host.clone(), str::to_ascii_lowercase);
    let ok = !rp_id.is_empty() && (host == rp_id || host.ends_with(&format!(".{rp_id}")));
    if ok { Ok(rp_id) } else { Err(PasskeyError::WrongSite) }
}

/// Whether the entry holds a passkey for `rp_id` allowed by the request.
fn answers(entry: &EntryRef<'_>, rp_id: &str, request: &RequestOptions) -> bool {
    has_passkey(entry)
        && text(entry, field::RELYING_PARTY).eq_ignore_ascii_case(rp_id)
        && (request.allow_credentials.is_empty()
            || request.allow_credentials.iter().any(|allowed| allowed.id.trim_end_matches('=') == credential_id(entry)))
}

/// The client data to return and its SHA-256 (what is signed). A browser that sent its own hash
/// uses its own clientDataJSON, so a placeholder goes back (Android's guidance); otherwise DLOCK
/// builds it like KeePassXC.
fn client_data(caller: &Caller<'_>, kind: &str, challenge: &str) -> (Vec<u8>, Vec<u8>) {
    match caller.client_data_hash {
        Some(hash) => (b"{}".to_vec(), hash.to_vec()),
        None => {
            let json = json!({
                "type": kind,
                "challenge": challenge.trim_end_matches('='),
                "origin": caller.origin,
                "crossOrigin": false,
            })
            .to_string()
            .into_bytes();
            let hash = Sha256::digest(&json).to_vec();
            (json, hash)
        }
    }
}

fn uv(caller: &Caller<'_>) -> u8 {
    if caller.user_verified { FLAG_UV } else { 0 }
}

/// WebAuthn authenticator data: SHA-256 of the RP ID, flags, a zero counter and, when registering,
/// the attested credential (AAGUID, credential ID, COSE public key).
fn authenticator_data(rp_id: &str, flags: u8, attested: Option<(&[u8], &VerifyingKey)>) -> Vec<u8> {
    let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
    data.push(flags);
    data.extend_from_slice(&0u32.to_be_bytes());
    if let Some((credential_id, key)) = attested {
        data.extend_from_slice(&AAGUID);
        data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
        data.extend_from_slice(credential_id);
        data.extend_from_slice(&cose_key(key));
    }
    data
}

/// The public key as a COSE_Key map (kty EC2, alg ES256, crv P-256, x, y), in CTAP2's key order.
fn cose_key(key: &VerifyingKey) -> Vec<u8> {
    let point = key.to_sec1_point(false);
    let coordinate = |part: Option<&[u8]>| cbor_bytes(part.unwrap_or_default());
    cbor_map(&[
        (cbor_int(1), cbor_int(2)),
        (cbor_int(3), cbor_int(ES256)),
        (cbor_int(-1), cbor_int(1)),
        (cbor_int(-2), coordinate(point.x().map(|x| x.as_slice()))),
        (cbor_int(-3), coordinate(point.y().map(|y| y.as_slice()))),
    ])
}

fn signing_key(entry: &EntryRef<'_>) -> Result<SigningKey, PasskeyError> {
    SigningKey::from_pkcs8_pem(entry.get(field::PRIVATE_KEY_PEM).unwrap_or_default().trim())
        .map_err(|_| PasskeyError::UnsupportedKey)
}

/// The credential ID (StrongBox's older field first, like KeePassXC), without padding.
fn credential_id(entry: &EntryRef<'_>) -> String {
    let id = entry.get(field::GENERATED_USER_ID).or_else(|| entry.get(field::CREDENTIAL_ID)).unwrap_or_default();
    id.trim_end_matches('=').to_string()
}

fn username(entry: &EntryRef<'_>) -> String {
    entry.get(field::KPXC_USERNAME).or_else(|| entry.get(field::USERNAME)).unwrap_or_default().to_string()
}

/// A BE/BS flag field: "1" or "true" is set; a missing field counts as set (KeePassXC 2.7.12+).
fn flag_set(entry: &EntryRef<'_>, name: &str) -> bool {
    entry.get(name).is_none_or(|value| value == "1" || value.eq_ignore_ascii_case("true"))
}

fn text(entry: &EntryRef<'_>, name: &str) -> String {
    entry.get(name).unwrap_or_default().to_string()
}

// --- A minimal CBOR writer (RFC 8949) for the fixed WebAuthn structures above ---

fn cbor_head(major: u8, value: u64) -> Vec<u8> {
    let major = major << 5;
    match value {
        0..=23 => vec![major | value as u8],
        24..=0xff => vec![major | 24, value as u8],
        0x100..=0xffff => [vec![major | 25], (value as u16).to_be_bytes().to_vec()].concat(),
        0x1_0000..=0xffff_ffff => [vec![major | 26], (value as u32).to_be_bytes().to_vec()].concat(),
        _ => [vec![major | 27], value.to_be_bytes().to_vec()].concat(),
    }
}

fn cbor_int(value: i64) -> Vec<u8> {
    if value >= 0 { cbor_head(0, value as u64) } else { cbor_head(1, (-1 - value) as u64) }
}

fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
    [cbor_head(2, bytes.len() as u64), bytes.to_vec()].concat()
}

fn cbor_text(text: &str) -> Vec<u8> {
    [cbor_head(3, text.len() as u64), text.as_bytes().to_vec()].concat()
}

fn cbor_map(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = cbor_head(5, pairs.len() as u64);
    for (key, value) in pairs {
        out.extend_from_slice(key);
        out.extend_from_slice(value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbor_matches_rfc_8949_examples() {
        assert_eq!(cbor_int(0), [0x00]);
        assert_eq!(cbor_int(23), [0x17]);
        assert_eq!(cbor_int(24), [0x18, 0x18]);
        assert_eq!(cbor_int(1000), [0x19, 0x03, 0xe8]);
        assert_eq!(cbor_int(1_000_000), [0x1a, 0x00, 0x0f, 0x42, 0x40]);
        assert_eq!(cbor_int(-1), [0x20]);
        assert_eq!(cbor_int(-7), [0x26]);
        assert_eq!(cbor_int(-100), [0x38, 0x63]);
        assert_eq!(cbor_bytes(&[1, 2, 3, 4]), [0x44, 1, 2, 3, 4]);
        assert_eq!(cbor_text("IETF"), [0x64, b'I', b'E', b'T', b'F']);
        assert_eq!(cbor_map(&[]), [0xa0]);
        assert_eq!(cbor_map(&[(cbor_int(1), cbor_int(2)), (cbor_int(3), cbor_int(4))]), [0xa2, 0x01, 0x02, 0x03, 0x04]);
    }

    #[test]
    fn rp_ids_must_belong_to_the_origin() {
        assert_eq!(checked_rp_id(None, "https://www.Example.com"), Ok("www.example.com".into()));
        assert_eq!(checked_rp_id(Some("example.com"), "https://login.example.com"), Ok("example.com".into()));
        assert_eq!(checked_rp_id(Some("other.com"), "https://example.com"), Err(PasskeyError::WrongSite));
        assert_eq!(checked_rp_id(Some("ample.com"), "https://example.com"), Err(PasskeyError::WrongSite));
        assert_eq!(checked_rp_id(Some("example.com"), "http://example.com"), Err(PasskeyError::NotHttps));
        assert_eq!(checked_rp_id(None, "android:apk-key-hash:abc"), Err(PasskeyError::NotHttps));
    }
}
