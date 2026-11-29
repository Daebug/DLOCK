//! Per-device settings (auto-lock, fingerprint unlock, Recently Deleted), kept as JSON next to the vault, outside it:
//! they are needed while the vault is locked and differ between devices. They hold no secrets.

use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Allowed range for [`Settings::idle_lock_minutes`].
pub const IDLE_LOCK_MINUTES: std::ops::RangeInclusive<u32> = 1..=60;
/// Allowed range for [`Settings::background_lock_seconds`].
pub const BACKGROUND_LOCK_SECONDS: std::ops::RangeInclusive<u32> = 0..=300;
/// Allowed range for [`Settings::master_password_days`].
pub const MASTER_PASSWORD_DAYS: std::ops::RangeInclusive<u32> = 1..=30;
/// Allowed range for [`Settings::recently_deleted_days`] (0 = never delete for good).
pub const RECENTLY_DELETED_DAYS: std::ops::RangeInclusive<u32> = 0..=365;

/// Settings as stored in `settings.json`. A missing field gets its default, unknown fields are
/// ignored, so files from older or newer DLOCK versions still load.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    /// Lock after this many minutes without use.
    pub idle_lock_minutes: u32,
    /// Lock this many seconds after DLOCK goes to the background (Android) or is minimised
    /// (Windows); 0 = immediately.
    pub background_lock_seconds: u32,
    /// Lock as soon as the phone's screen turns off (Android), or Windows locks or goes to sleep.
    pub lock_on_screen_off: bool,
    /// Fingerprint unlock is wanted (Android). Whether it currently works also depends on the
    /// phone (reboot, enrolled fingerprints), which the Kotlin side checks.
    pub quick_unlock: bool,
    /// Fingerprint unlock stops working this many days after the last master-password unlock.
    pub master_password_days: u32,
    /// Entries in Recently Deleted are deleted for good this many days after they were deleted
    /// (checked when the vault is unlocked); 0 = never.
    pub recently_deleted_days: u32,
    /// The leak check (Have I Been Pwned's Pwned Passwords) may be used. Off by default: it is the
    /// only feature that goes online.
    pub breach_check: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            idle_lock_minutes: 5,
            background_lock_seconds: 60,
            lock_on_screen_off: true,
            quick_unlock: false,
            master_password_days: 7,
            recently_deleted_days: 30,
            breach_check: false,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("the inactivity time must be between 1 and 60 minutes")]
    IdleLockOutOfRange,

    #[error("the background time must be between 0 seconds and 5 minutes")]
    BackgroundLockOutOfRange,

    #[error("the master password interval must be between 1 and 30 days")]
    MasterPasswordDaysOutOfRange,

    #[error("Recently Deleted can keep entries for at most 365 days")]
    RecentlyDeletedDaysOutOfRange,

    #[error("could not save the settings: {0}")]
    Io(#[from] io::Error),
}

impl Settings {
    pub fn validate(&self) -> Result<(), SettingsError> {
        if !IDLE_LOCK_MINUTES.contains(&self.idle_lock_minutes) {
            return Err(SettingsError::IdleLockOutOfRange);
        }
        if !BACKGROUND_LOCK_SECONDS.contains(&self.background_lock_seconds) {
            return Err(SettingsError::BackgroundLockOutOfRange);
        }
        if !MASTER_PASSWORD_DAYS.contains(&self.master_password_days) {
            return Err(SettingsError::MasterPasswordDaysOutOfRange);
        }
        if !RECENTLY_DELETED_DAYS.contains(&self.recently_deleted_days) {
            return Err(SettingsError::RecentlyDeletedDaysOutOfRange);
        }
        Ok(())
    }
}

/// Reads the settings file. A missing, unreadable or invalid file gives the defaults, which are
/// the strict choice, so a damaged file never leaves the vault unlocked for longer.
pub fn load(path: &Path) -> Settings {
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<Settings>(&text).ok())
        .filter(|settings| settings.validate().is_ok())
        .unwrap_or_default()
}

/// Checks and writes the settings: to a temporary file first, then renamed over the old one, so
/// the file is never half-written.
pub fn save(path: &Path, settings: &Settings) -> Result<(), SettingsError> {
    settings.validate()?;
    let text = serde_json::to_string_pretty(settings).map_err(io::Error::other)?;
    let temp = path.with_extension("json.tmp");
    fs::write(&temp, text)?;
    fs::rename(&temp, path)?;
    Ok(())
}
