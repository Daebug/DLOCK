//! Windows only: listens to messages Windows sends DLOCK's main window and turns them into
//! auto-lock events — Windows locking (Win+L) or going to sleep, and DLOCK being minimised or
//! restored — and passes the auto-type hotkey on to `autotype.rs`. The auto-lock rules (what locks
//! when) stay in `shared.rs`, the same as on Android.
//!
//! It "subclasses" the window: Windows calls [`window_proc`] for every message first, which then
//! passes the message on unchanged. Session-lock and sleep messages only arrive after registering
//! for them, which happens here too; if registering fails, the inactivity lock still works.

use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::Power::{
    HPOWERNOTIFY, RegisterSuspendResumeNotification, UnregisterSuspendResumeNotification,
};
use windows::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::{
    DEVICE_NOTIFY_WINDOW_HANDLE, PBT_APMSUSPEND, SIZE_MAXIMIZED, SIZE_MINIMIZED, SIZE_RESTORED,
    WM_HOTKEY, WM_NCDESTROY, WM_POWERBROADCAST, WM_SIZE, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK,
};

use crate::autotype;
use crate::shared::SESSION;

/// Identifies DLOCK's subclass among others on the same window (tao adds its own).
const SUBCLASS_ID: usize = 0x444c_4f43; // "DLOC"

/// Whether the window is minimised, so only changes are reported (WM_SIZE also arrives for every
/// resize).
static MINIMISED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, PartialEq)]
enum Event {
    /// Windows locked or is going to sleep.
    DeviceLocked,
    Minimised,
    Restored,
}

/// The auto-lock event a window message stands for, if any.
fn event_for(message: u32, wparam: usize) -> Option<Event> {
    match message {
        WM_WTSSESSION_CHANGE if wparam == WTS_SESSION_LOCK as usize => Some(Event::DeviceLocked),
        WM_POWERBROADCAST if wparam == PBT_APMSUSPEND as usize => Some(Event::DeviceLocked),
        WM_SIZE if wparam == SIZE_MINIMIZED as usize => Some(Event::Minimised),
        WM_SIZE if wparam == SIZE_RESTORED as usize || wparam == SIZE_MAXIMIZED as usize => Some(Event::Restored),
        _ => None,
    }
}

/// Starts listening on `hwnd` (DLOCK's main window). Must run on the window's own thread (the
/// main thread, e.g. in Tauri's `setup`).
pub fn watch(hwnd: HWND) {
    // SAFETY: `hwnd` is DLOCK's live main window and this runs on its thread; the subclass and
    // registrations are removed again in `window_proc` when the window is destroyed.
    unsafe {
        let power = RegisterSuspendResumeNotification(HANDLE(hwnd.0), DEVICE_NOTIFY_WINDOW_HANDLE)
            .unwrap_or(HPOWERNOTIFY(0));
        let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
        // The power registration handle rides along as the subclass's data, for unregistering.
        let _ = SetWindowSubclass(hwnd, Some(window_proc), SUBCLASS_ID, power.0 as usize);
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _id: usize,
    power: usize,
) -> LRESULT {
    if message == WM_NCDESTROY {
        autotype::unregister(hwnd);
        // SAFETY: the window still exists while it handles WM_NCDESTROY; these undo `watch`.
        unsafe {
            let _ = WTSUnRegisterSessionNotification(hwnd);
            if power != 0 {
                let _ = UnregisterSuspendResumeNotification(HPOWERNOTIFY(power as isize));
            }
            let _ = RemoveWindowSubclass(hwnd, Some(window_proc), SUBCLASS_ID);
        }
    } else if message == WM_HOTKEY && wparam.0 == autotype::HOTKEY_ID as usize {
        autotype::hotkey_pressed(hwnd);
    } else if let Some(event) = event_for(message, wparam.0) {
        handle(event);
    }
    // SAFETY: passes the message on to the window's normal handling, as subclasses must.
    unsafe { DefSubclassProc(hwnd, message, wparam, lparam) }
}

/// Applies `event` on a worker thread: the session may be busy unlocking (Argon2, ~0.7 s), and
/// the window must not freeze meanwhile. Errors mean the state is unusable; the next use of the
/// session reports them.
fn handle(event: Event) {
    let change = match event {
        Event::DeviceLocked => None,
        Event::Minimised => Some(true),
        Event::Restored => Some(false),
    };
    if let Some(minimised) = change
        && MINIMISED.swap(minimised, Ordering::SeqCst) == minimised
    {
        return;
    }
    thread::spawn(move || {
        let _ = match event {
            Event::DeviceLocked => SESSION.screen_turned_off(),
            Event::Minimised => SESSION.went_to_background(),
            Event::Restored => SESSION.came_to_foreground(),
        };
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_messages_become_auto_lock_events() {
        assert_eq!(event_for(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK as usize), Some(Event::DeviceLocked));
        assert_eq!(event_for(WM_POWERBROADCAST, PBT_APMSUSPEND as usize), Some(Event::DeviceLocked));
        assert_eq!(event_for(WM_SIZE, SIZE_MINIMIZED as usize), Some(Event::Minimised));
        assert_eq!(event_for(WM_SIZE, SIZE_RESTORED as usize), Some(Event::Restored));
        assert_eq!(event_for(WM_SIZE, SIZE_MAXIMIZED as usize), Some(Event::Restored));
    }

    #[test]
    fn other_messages_are_ignored() {
        // Unlock of the Windows session (WTS_SESSION_UNLOCK = 8) and resume from sleep
        // (PBT_APMRESUMEAUTOMATIC = 18) don't unlock anything.
        assert_eq!(event_for(WM_WTSSESSION_CHANGE, 8), None);
        assert_eq!(event_for(WM_POWERBROADCAST, 18), None);
        assert_eq!(event_for(WM_NCDESTROY, 0), None);
    }
}
