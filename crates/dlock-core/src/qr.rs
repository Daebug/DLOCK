//! Reads `otpauth://` links (2FA setup) and DLOCK pairing codes from pictures of QR codes (a
//! screenshot, a saved image or a camera frame). Everything runs on the device.

use std::io::Cursor;

use image::imageops::FilterType;
use image::{ImageError, ImageFormat, ImageReader, Limits};

/// Largest picture file accepted; phone photos are a few MB.
pub const MAX_IMAGE_BYTES: usize = 20 * 1024 * 1024;
/// Largest width or height decoded. Checked before decoding, so a small file that claims a huge
/// size can't use up memory.
const MAX_DIMENSION: u32 = 10_000;
/// Most memory the image decoder may use at once.
const MAX_DECODE_ALLOC: u64 = 512 * 1024 * 1024;
/// Pictures are shrunk to at most this width/height before searching: phone photos are large,
/// and searching bigger pictures is slower without finding more.
const SEARCH_DIMENSION: u32 = 2_000;

/// Why no 2FA link came out of a picture. Messages never contain the picture's content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum QrError {
    #[error("the picture is too large")]
    TooLarge,
    #[error("the picture can't be read; use a PNG or JPEG image")]
    UnsupportedImage,
    #[error("no QR code found in the picture")]
    NoQrFound,
    #[error("the QR code isn't a 2FA setup code (otpauth://)")]
    NotOtpauth,
    #[error("the QR code isn't a DLOCK pairing code; on the laptop open Settings → Devices → Add a device")]
    NotPairing,
    #[error("the QR code isn't a DLOCK sharing code; on the other device open Share and show its code")]
    NotShare,
}

/// The `otpauth://` link in the first QR code of a PNG or JPEG picture that holds one.
pub fn decode_qr(bytes: &[u8]) -> Result<String, QrError> {
    decode_starting_with(bytes, "otpauth://", QrError::NotOtpauth)
}

/// The text of the first DLOCK pairing QR code (see [`crate::pairing`]) in a PNG or JPEG picture.
pub fn decode_pairing_qr(bytes: &[u8]) -> Result<String, QrError> {
    decode_starting_with(bytes, crate::pairing::QR_PREFIX, QrError::NotPairing)
}

/// The text of the first DLOCK sharing QR code (see [`crate::share`]) in a PNG or JPEG picture.
pub fn decode_share_qr(bytes: &[u8]) -> Result<String, QrError> {
    decode_starting_with(bytes, crate::share::QR_PREFIX, QrError::NotShare)
}

/// The text of the first QR code starting with `prefix` (any case); `other` if the picture only
/// has other QR codes.
fn decode_starting_with(bytes: &[u8], prefix: &str, other: QrError) -> Result<String, QrError> {
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(QrError::TooLarge);
    }
    let mut reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| QrError::UnsupportedImage)?;
    if !matches!(reader.format(), Some(ImageFormat::Png | ImageFormat::Jpeg)) {
        return Err(QrError::UnsupportedImage);
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DIMENSION);
    limits.max_image_height = Some(MAX_DIMENSION);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    reader.limits(limits);
    let picture = reader.decode().map_err(|err| match err {
        ImageError::Limits(_) => QrError::TooLarge,
        _ => QrError::UnsupportedImage,
    })?;

    let picture = if picture.width() > SEARCH_DIMENSION || picture.height() > SEARCH_DIMENSION {
        // Keeps the aspect ratio; Triangle is a fast filter that keeps QR edges clear enough.
        picture.resize(SEARCH_DIMENSION, SEARCH_DIMENSION, FilterType::Triangle)
    } else {
        picture
    };

    let mut prepared = rqrr::PreparedImage::prepare(picture.into_luma8());
    let mut found_other = false;
    for grid in prepared.detect_grids() {
        let Ok((_, content)) = grid.decode() else {
            continue;
        };
        let content = content.trim();
        if content.get(..prefix.len()).is_some_and(|start| start.eq_ignore_ascii_case(prefix)) {
            return Ok(content.to_string());
        }
        found_other = true;
    }
    Err(if found_other { other } else { QrError::NoQrFound })
}
