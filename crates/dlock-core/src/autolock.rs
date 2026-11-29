//! When the vault should lock by itself: after a time without use, or a time after DLOCK went to
//! the background. The caller passes the current time, read from the wall clock so that time the
//! phone spends asleep counts too.

use std::time::{Duration, SystemTime};

use crate::settings::Settings;

#[derive(Debug)]
pub struct AutoLock {
    last_activity: SystemTime,
    background_since: Option<SystemTime>,
}

impl AutoLock {
    pub fn new(now: SystemTime) -> Self {
        Self {
            last_activity: now,
            background_since: None,
        }
    }

    /// The user did something in DLOCK (or used autofill); the inactivity time starts again.
    pub fn note_activity(&mut self, now: SystemTime) {
        self.last_activity = now;
    }

    /// DLOCK went to the background. A second call keeps the first time.
    pub fn went_to_background(&mut self, now: SystemTime) {
        self.background_since.get_or_insert(now);
    }

    pub fn came_to_foreground(&mut self) {
        self.background_since = None;
    }

    /// Whether an unlocked vault should lock now. If the clock was set back, the times are moved
    /// to `now`, so the vault still locks at most one full waiting time later.
    pub fn is_due(&mut self, now: SystemTime, settings: &Settings) -> bool {
        let idle = Duration::from_secs(u64::from(settings.idle_lock_minutes) * 60);
        if elapsed_or_reset(&mut self.last_activity, now) >= idle {
            return true;
        }
        let background = Duration::from_secs(u64::from(settings.background_lock_seconds));
        self.background_since
            .as_mut()
            .is_some_and(|since| elapsed_or_reset(since, now) >= background)
    }
}

/// Time since `since`; a `since` in the future (clock set back) becomes `now`.
fn elapsed_or_reset(since: &mut SystemTime, now: SystemTime) -> Duration {
    now.duration_since(*since).unwrap_or_else(|_| {
        *since = now;
        Duration::ZERO
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000 + seconds)
    }

    fn settings(idle_lock_minutes: u32, background_lock_seconds: u32) -> Settings {
        Settings { idle_lock_minutes, background_lock_seconds, ..Settings::default() }
    }

    #[test]
    fn locks_after_the_idle_time() {
        let mut auto_lock = AutoLock::new(at(0));
        assert!(!auto_lock.is_due(at(299), &settings(5, 60)));
        assert!(auto_lock.is_due(at(300), &settings(5, 60)));
    }

    #[test]
    fn activity_restarts_the_idle_time() {
        let mut auto_lock = AutoLock::new(at(0));
        auto_lock.note_activity(at(200));
        assert!(!auto_lock.is_due(at(499), &settings(5, 60)));
        assert!(auto_lock.is_due(at(500), &settings(5, 60)));
    }

    #[test]
    fn locks_after_the_background_time() {
        let mut auto_lock = AutoLock::new(at(0));
        auto_lock.went_to_background(at(10));
        assert!(!auto_lock.is_due(at(69), &settings(5, 60)));
        assert!(auto_lock.is_due(at(70), &settings(5, 60)));
    }

    #[test]
    fn zero_background_seconds_locks_immediately() {
        let mut auto_lock = AutoLock::new(at(0));
        auto_lock.went_to_background(at(10));
        assert!(auto_lock.is_due(at(10), &settings(5, 0)));
    }

    #[test]
    fn coming_back_stops_the_background_time() {
        let mut auto_lock = AutoLock::new(at(0));
        auto_lock.went_to_background(at(10));
        auto_lock.came_to_foreground();
        assert!(!auto_lock.is_due(at(200), &settings(5, 60)));
    }

    #[test]
    fn a_second_background_call_keeps_the_first_time() {
        let mut auto_lock = AutoLock::new(at(0));
        auto_lock.went_to_background(at(10));
        auto_lock.went_to_background(at(50));
        assert!(auto_lock.is_due(at(70), &settings(5, 60)));
    }

    #[test]
    fn activity_in_the_background_does_not_stop_the_background_time() {
        let mut auto_lock = AutoLock::new(at(0));
        auto_lock.went_to_background(at(10));
        auto_lock.note_activity(at(60));
        assert!(auto_lock.is_due(at(70), &settings(5, 60)));
    }

    #[test]
    fn clock_set_back_still_locks_one_waiting_time_later() {
        let mut auto_lock = AutoLock::new(at(1000));
        assert!(!auto_lock.is_due(at(0), &settings(5, 60)));
        assert!(!auto_lock.is_due(at(299), &settings(5, 60)));
        assert!(auto_lock.is_due(at(300), &settings(5, 60)));
    }
}
