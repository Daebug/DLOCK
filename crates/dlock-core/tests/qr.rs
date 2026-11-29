//! Tests for reading 2FA links from QR-code pictures. The QR codes are drawn here with fake links.

use std::io::Cursor;

use dlock_core::qr::{decode_pairing_qr, decode_qr, QrError, MAX_IMAGE_BYTES};
use dlock_core::totp::OtpSettings;
use image::{imageops, DynamicImage, GrayImage, ImageFormat, Luma};
use qrcode::{Color, QrCode};

const LINK: &str =
    "otpauth://totp/Example%202FA:test%40example.com?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=Example%202FA";
const WHITE: Luma<u8> = Luma([255]);
const BLACK: Luma<u8> = Luma([0]);
/// The blank border a QR code needs around it, in modules.
const QUIET_ZONE: u32 = 4;

/// A QR code holding `text`, each module `module` pixels wide, with its quiet zone.
fn qr_picture(text: &str, module: u32) -> GrayImage {
    let code = QrCode::new(text.as_bytes()).expect("encode QR");
    let width = code.width() as u32;
    let colors = code.to_colors();
    let size = (width + 2 * QUIET_ZONE) * module;
    GrayImage::from_fn(size, size, |x, y| {
        let (mx, my) = (x / module, y / module);
        let inside = (QUIET_ZONE..QUIET_ZONE + width).contains(&mx) && (QUIET_ZONE..QUIET_ZONE + width).contains(&my);
        if inside && colors[((my - QUIET_ZONE) * width + mx - QUIET_ZONE) as usize] == Color::Dark {
            BLACK
        } else {
            WHITE
        }
    })
}

fn encode(picture: GrayImage, format: ImageFormat) -> Vec<u8> {
    let mut bytes = Vec::new();
    DynamicImage::ImageLuma8(picture)
        .write_to(&mut Cursor::new(&mut bytes), format)
        .expect("encode picture");
    bytes
}

#[test]
fn reads_png_at_several_sizes() {
    for module in [2, 4, 10] {
        let bytes = encode(qr_picture(LINK, module), ImageFormat::Png);
        assert_eq!(decode_qr(&bytes).as_deref(), Ok(LINK), "module size {module}");
    }
}

#[test]
fn reads_jpeg() {
    let bytes = encode(qr_picture(LINK, 6), ImageFormat::Jpeg);
    assert_eq!(decode_qr(&bytes).as_deref(), Ok(LINK));
}

#[test]
fn finds_the_code_inside_a_bigger_picture() {
    // Like a screenshot: grey background, other shapes, the QR code off to one side.
    let mut screen = GrayImage::from_pixel(1200, 800, Luma([200]));
    imageops::overlay(&mut screen, &GrayImage::from_pixel(300, 120, Luma([40])), 40, 40);
    imageops::overlay(&mut screen, &qr_picture(LINK, 5), 650, 220);
    let bytes = encode(screen, ImageFormat::Png);
    assert_eq!(decode_qr(&bytes).as_deref(), Ok(LINK));
}

#[test]
fn shrinks_large_photos_before_searching() {
    let mut photo = GrayImage::from_pixel(4000, 3000, WHITE);
    imageops::overlay(&mut photo, &qr_picture(LINK, 30), 900, 400);
    let bytes = encode(photo, ImageFormat::Jpeg);
    assert_eq!(decode_qr(&bytes).as_deref(), Ok(LINK));
}

#[test]
fn decoded_link_is_a_valid_2fa_setup() {
    let bytes = encode(qr_picture(LINK, 4), ImageFormat::Png);
    let settings = OtpSettings::from_otpauth(&decode_qr(&bytes).unwrap()).expect("valid link");
    assert_eq!(settings.info().issuer, "Example 2FA");
}

#[test]
fn other_qr_codes_are_not_2fa() {
    let bytes = encode(qr_picture("https://example.com/", 4), ImageFormat::Png);
    assert_eq!(decode_qr(&bytes), Err(QrError::NotOtpauth));
}

#[test]
fn blank_picture_has_no_code() {
    let bytes = encode(GrayImage::from_pixel(400, 300, WHITE), ImageFormat::Png);
    assert_eq!(decode_qr(&bytes), Err(QrError::NoQrFound));
}

#[test]
fn rejects_what_isnt_a_png_or_jpeg() {
    assert_eq!(decode_qr(b"not a picture at all"), Err(QrError::UnsupportedImage));
    assert_eq!(decode_qr(&[]), Err(QrError::UnsupportedImage));
    // A 1×1 GIF: a real picture format, but not one DLOCK reads.
    let gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x00;";
    assert_eq!(decode_qr(gif), Err(QrError::UnsupportedImage));
    // A PNG cut short.
    let png = encode(qr_picture(LINK, 4), ImageFormat::Png);
    assert_eq!(decode_qr(&png[..png.len() / 2]), Err(QrError::UnsupportedImage));
}

#[test]
fn rejects_oversized_files_and_dimensions() {
    assert_eq!(decode_qr(&vec![0; MAX_IMAGE_BYTES + 1]), Err(QrError::TooLarge));
    // Small file, huge width: refused before the pixels are decoded.
    let wide = encode(GrayImage::from_pixel(10_001, 1, WHITE), ImageFormat::Png);
    assert!(wide.len() < 1_000_000);
    assert_eq!(decode_qr(&wide), Err(QrError::TooLarge));
}

#[test]
fn reads_a_pairing_code_and_tells_it_apart_from_2fa() {
    let pairing = "dlock-pair:{\"v\":1}";
    let picture = encode(qr_picture(pairing, 6), ImageFormat::Png);
    assert_eq!(decode_pairing_qr(&picture), Ok(pairing.to_string()));
    assert_eq!(decode_qr(&picture), Err(QrError::NotOtpauth));
    let otp = encode(qr_picture("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP", 6), ImageFormat::Png);
    assert_eq!(decode_pairing_qr(&otp), Err(QrError::NotPairing));
}
