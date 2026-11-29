//! The laptop's pairing QR code: what it holds, how it's written as text, and the black/white
//! squares the UI draws. A phone that scans it can connect once, with the one-time code, during
//! the few minutes the laptop shows it (see [`crate::sync_link`]).
//!
//! QR text: `dlock-pair:` followed by JSON `{"v":1,"k":"<laptop key, hex>","s":"<one-time code,
//! hex>","a":"<ip:port>","n":"<laptop name>"}`.

use rand::TryRng;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};

use crate::sync_link::{PairingSecret, PublicKey};

/// Start of every pairing QR's text; the QR reader looks for it.
pub const QR_PREFIX: &str = "dlock-pair:";
const VERSION: u8 = 1;
/// Longest device name kept (names are shown, never trusted).
pub const MAX_NAME_CHARS: usize = 60;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PairingError {
    #[error("this isn't a DLOCK pairing QR code")]
    NotPairing,
    #[error("this pairing QR code is from a newer DLOCK; update DLOCK on this device")]
    NewerVersion,
    #[error("the pairing QR code is damaged")]
    Damaged,
    #[error("the QR code couldn't be made")]
    TooLong,
    #[error("the device's random source failed")]
    Random,
}

/// What the laptop's pairing QR holds. Not secret once shown, except `secret`, which is only valid
/// for one connection within a few minutes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingOffer {
    pub key: PublicKey,
    pub secret: PairingSecret,
    /// Where the phone connects, e.g. "192.168.1.20:47819".
    pub address: String,
    pub name: String,
}

#[derive(Serialize, Deserialize)]
struct QrJson {
    v: u8,
    k: String,
    s: String,
    a: String,
    n: String,
}

impl PairingOffer {
    pub fn to_qr_text(&self) -> String {
        let json = QrJson {
            v: VERSION,
            k: hex(&self.key),
            s: hex(&self.secret),
            a: self.address.clone(),
            n: self.name.clone(),
        };
        // Serialising plain strings and numbers can't fail.
        format!("{QR_PREFIX}{}", serde_json::to_string(&json).unwrap_or_default())
    }

    pub fn from_qr_text(text: &str) -> Result<Self, PairingError> {
        let json = text.trim().strip_prefix(QR_PREFIX).ok_or(PairingError::NotPairing)?;
        let version: serde_json::Value = serde_json::from_str(json).map_err(|_| PairingError::Damaged)?;
        if version.get("v").and_then(serde_json::Value::as_u64).is_some_and(|v| v > u64::from(VERSION)) {
            return Err(PairingError::NewerVersion);
        }
        let json: QrJson = serde_json::from_value(version).map_err(|_| PairingError::Damaged)?;
        Ok(Self {
            key: unhex(&json.k).ok_or(PairingError::Damaged)?,
            secret: unhex(&json.s).ok_or(PairingError::Damaged)?,
            address: json.a,
            name: clean_name(&json.n),
        })
    }
}

/// A new one-time code from the operating system's secure random source.
pub fn new_secret() -> Result<PairingSecret, PairingError> {
    let mut secret = [0; 32];
    SysRng.try_fill_bytes(&mut secret).map_err(|_| PairingError::Random)?;
    Ok(secret)
}

/// A device name as shown: control characters removed, trimmed, at most [`MAX_NAME_CHARS`].
pub fn clean_name(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).take(MAX_NAME_CHARS).collect::<String>().trim().to_string()
}

/// The squares of a QR code, row by row (`true` = dark), `size` × `size`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QrMatrix {
    pub size: usize,
    pub dark: Vec<bool>,
}

pub fn qr_matrix(text: &str) -> Result<QrMatrix, PairingError> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|_| PairingError::TooLong)?;
    let dark = code.to_colors().into_iter().map(|color| color == qrcode::Color::Dark).collect();
    Ok(QrMatrix { size: code.width(), dark })
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn unhex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer() -> PairingOffer {
        PairingOffer { key: [1; 32], secret: [2; 32], address: "192.168.1.20:47819".into(), name: "Test laptop".into() }
    }

    #[test]
    fn qr_text_round_trips() {
        let text = offer().to_qr_text();
        assert!(text.starts_with(QR_PREFIX));
        assert_eq!(PairingOffer::from_qr_text(&text), Ok(offer()));
    }

    #[test]
    fn other_texts_are_refused() {
        assert_eq!(PairingOffer::from_qr_text("otpauth://totp/x?secret=AA"), Err(PairingError::NotPairing));
        assert_eq!(PairingOffer::from_qr_text("dlock-pair:{"), Err(PairingError::Damaged));
        let short_key = offer().to_qr_text().replace(&"01".repeat(32), "0101");
        assert_eq!(PairingOffer::from_qr_text(&short_key), Err(PairingError::Damaged));
        let newer = offer().to_qr_text().replace("\"v\":1", "\"v\":2");
        assert_eq!(PairingOffer::from_qr_text(&newer), Err(PairingError::NewerVersion));
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name("  Phone\n\u{7}  "), "Phone");
        assert_eq!(clean_name(&"x".repeat(100)).len(), MAX_NAME_CHARS);
    }

    #[test]
    fn secrets_differ_and_the_qr_has_squares() {
        assert_ne!(new_secret().unwrap(), new_secret().unwrap());
        let matrix = qr_matrix(&offer().to_qr_text()).unwrap();
        assert_eq!(matrix.dark.len(), matrix.size * matrix.size);
        assert!(matrix.size >= 21);
    }
}
