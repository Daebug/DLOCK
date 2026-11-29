//! Settings file tests.

use std::fs;
use std::path::{Path, PathBuf};

use dlock_core::settings::{self, Settings, SettingsError};

/// Path of a not-yet-existing settings file in an empty folder for one test.
fn settings_path(test_name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("settings").join(test_name);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clear test folder");
    }
    fs::create_dir_all(&dir).expect("create test folder");
    dir.join("settings.json")
}

#[test]
fn defaults_are_strict() {
    let defaults = Settings::default();
    assert_eq!(defaults.idle_lock_minutes, 5);
    assert_eq!(defaults.background_lock_seconds, 60);
    assert!(defaults.lock_on_screen_off);
    assert!(!defaults.quick_unlock);
    assert_eq!(defaults.master_password_days, 7);
    assert_eq!(defaults.recently_deleted_days, 30);
    assert!(!defaults.breach_check, "nothing goes online unless turned on");
}

#[test]
fn a_missing_file_gives_the_defaults() {
    assert_eq!(settings::load(&settings_path("missing")), Settings::default());
}

#[test]
fn saved_settings_load_again() {
    let path = settings_path("round_trip");
    let changed = Settings {
        idle_lock_minutes: 15,
        background_lock_seconds: 0,
        lock_on_screen_off: false,
        quick_unlock: true,
        master_password_days: 30,
        recently_deleted_days: 0,
        breach_check: true,
    };
    settings::save(&path, &Settings::default()).expect("save defaults");
    settings::save(&path, &changed).expect("save over the existing file");
    assert_eq!(settings::load(&path), changed);
    assert!(!path.with_extension("json.tmp").exists());
}

#[test]
fn a_damaged_file_gives_the_defaults() {
    let path = settings_path("damaged");
    fs::write(&path, "{ not json").expect("write file");
    let keep = Settings { recently_deleted_days: 366, ..Settings::default() };
    assert!(matches!(settings::save(&path, &keep), Err(SettingsError::RecentlyDeletedDaysOutOfRange)));
    assert_eq!(settings::load(&path), Settings::default());
}

#[test]
fn out_of_range_values_in_the_file_give_the_defaults() {
    let path = settings_path("out_of_range");
    fs::write(&path, r#"{"idleLockMinutes": 100000, "backgroundLockSeconds": 30}"#).expect("write file");
    assert_eq!(settings::load(&path), Settings::default());
}

#[test]
fn missing_fields_get_their_default_and_unknown_fields_are_ignored() {
    let path = settings_path("partial");
    // A file from step 3, before fingerprint unlock existed.
    fs::write(&path, r#"{"idleLockMinutes": 10, "fromANewerVersion": true}"#).expect("write file");
    assert_eq!(settings::load(&path), Settings { idle_lock_minutes: 10, ..Settings::default() });
}

#[test]
fn save_refuses_values_out_of_range_and_keeps_the_old_file() {
    let path = settings_path("refused");
    settings::save(&path, &Settings::default()).expect("save defaults");
    let too_long = Settings { idle_lock_minutes: 61, ..Settings::default() };
    assert!(matches!(settings::save(&path, &too_long), Err(SettingsError::IdleLockOutOfRange)));
    let never = Settings { idle_lock_minutes: 0, ..Settings::default() };
    assert!(matches!(settings::save(&path, &never), Err(SettingsError::IdleLockOutOfRange)));
    let background = Settings { background_lock_seconds: 301, ..Settings::default() };
    assert!(matches!(settings::save(&path, &background), Err(SettingsError::BackgroundLockOutOfRange)));
    for days in [0, 31] {
        let interval = Settings { master_password_days: days, ..Settings::default() };
        assert!(matches!(settings::save(&path, &interval), Err(SettingsError::MasterPasswordDaysOutOfRange)));
    }
    let keep = Settings { recently_deleted_days: 366, ..Settings::default() };
    assert!(matches!(settings::save(&path, &keep), Err(SettingsError::RecentlyDeletedDaysOutOfRange)));
    assert_eq!(settings::load(&path), Settings::default());
}
