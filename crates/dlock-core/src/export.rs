//! Plain CSV export with Apple Passwords' columns (`Title,URL,Username,Password,Notes,OTPAuth`),
//! which DLOCK's own import (and Apple, Chrome and most password managers) read back. The file holds
//! every password unencrypted: the app only writes it after a strong warning, straight to the file
//! the user picked, and never passes its contents to the UI.

use std::io::Write;

use keepass::Database;
use keepass::db::fields;

use crate::entries;

/// Apple Passwords' export header; `import::detect_mapping` recognises every column.
pub const HEADER: [&str; 6] = ["Title", "URL", "Username", "Password", "Notes", "OTPAuth"];

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("could not write the CSV file: {0}")]
    Write(#[from] csv::Error),

    #[error("could not write the CSV file: {0}")]
    Io(#[from] std::io::Error),
}

/// Writes every entry outside the Recycle Bin (Wi-Fi networks too) and returns how many. 2FA goes
/// in `OTPAuth` exactly as stored (an `otpauth://` link for DLOCK, KeePassXC and KeePassDX).
/// Tags, extra fields, attachments and history aren't part of this format and are left out.
pub fn write_csv(db: &Database, out: &mut dyn Write) -> Result<usize, ExportError> {
    let mut writer = csv::Writer::from_writer(out);
    writer.write_record(HEADER)?;
    let mut count = 0;
    for entry in entries::live_entries(db) {
        let get = |name| entry.get(name).unwrap_or_default();
        writer.write_record([
            get(fields::TITLE),
            get(fields::URL),
            get(fields::USERNAME),
            get(fields::PASSWORD),
            get(fields::NOTES),
            get(fields::OTP),
        ])?;
        count += 1;
    }
    writer.flush()?;
    Ok(count)
}
