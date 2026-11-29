//! Windows only: auto-type. Press Ctrl+Alt+A in any app; DLOCK remembers that window, comes to the
//! front with a list of entries, and after you pick one it switches back and types the username,
//! Tab and the password as if typed on the keyboard (Windows' `SendInput`). Nothing is pressed
//! afterwards (no Enter), so you can check before signing in.
//!
//! Safety rules: DLOCK only types into the window that was active when you pressed the hotkey, and
//! stops if another window comes to the front while typing. Windows doesn't let normal apps type
//! into apps running as administrator (and doesn't report it), so nothing appears there.

use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use dlock_core::entries;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, KEYBD_EVENT_FLAGS, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOD_ALT,
    MOD_CONTROL, MOD_NOREPEAT, RegisterHotKey, SendInput, UnregisterHotKey, VIRTUAL_KEY, VK_TAB,
};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowTextW, IsWindow, SetForegroundWindow};

use crate::shared::SESSION;

/// The hotkey's id among DLOCK's hotkeys (it has only this one).
pub const HOTKEY_ID: i32 = 1;
/// Shown in Settings; must match [`register`].
const HOTKEY_LABEL: &str = "Ctrl+Alt+A";
/// Event the UI receives (with the window's title) when the hotkey was pressed.
const REQUEST_EVENT: &str = "auto-type-request";
/// How long DLOCK waits for Windows to switch to the target window.
const SWITCH_TIMEOUT: Duration = Duration::from_secs(1);

static APP: OnceLock<AppHandle> = OnceLock::new();

/// The window to type into (waiting for you to pick an entry) and the hotkey's state.
#[derive(Default)]
pub struct AutoTypeState {
    target: Mutex<Option<Target>>,
    problem: Mutex<Option<String>>,
}

#[derive(Clone)]
struct Target {
    /// The window handle as a number (handles can't be shared between threads as they are).
    window: isize,
    title: String,
}

#[derive(Serialize)]
pub struct AutoTypeStatus {
    hotkey: &'static str,
    /// Why the hotkey doesn't work, if it doesn't (e.g. another app already uses it).
    problem: Option<String>,
}

/// Registers Ctrl+Alt+A for DLOCK's main window. Must run on the window's thread.
pub fn register(app: &AppHandle, hwnd: HWND) {
    let _ = APP.set(app.clone());
    // SAFETY: `hwnd` is DLOCK's live main window; unregistered in `unregister` when it closes.
    let registered = unsafe { RegisterHotKey(Some(hwnd), HOTKEY_ID, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, u32::from(b'A')) };
    if registered.is_err()
        && let Ok(mut problem) = app.state::<AutoTypeState>().problem.lock()
    {
        *problem = Some(format!("{HOTKEY_LABEL} is already used by another app, so auto-type is off."));
    }
}

pub fn unregister(hwnd: HWND) {
    // SAFETY: undoes `register` for the same window; failing (never registered) is harmless.
    let _ = unsafe { UnregisterHotKey(Some(hwnd), HOTKEY_ID) };
}

/// The hotkey was pressed (called from DLOCK's window procedure, `own` = DLOCK's window).
pub fn hotkey_pressed(own: HWND) {
    // SAFETY: plain queries about the window that is active now.
    let (window, title) = unsafe {
        let window = GetForegroundWindow();
        let mut text = [0u16; 512];
        let length = GetWindowTextW(window, &mut text);
        (window, String::from_utf16_lossy(&text[..length.max(0) as usize]))
    };
    // Nothing to type into: DLOCK itself, or no window at all.
    if window.is_invalid() || window == own {
        return;
    }
    let Some(app) = APP.get().cloned() else {
        return;
    };
    if let Ok(mut target) = app.state::<AutoTypeState>().target.lock() {
        *target = Some(Target { window: window.0 as isize, title: title.clone() });
    }
    // Showing the window from inside its own message handling can deadlock, so a thread does it.
    thread::spawn(move || {
        let _ = app.emit(REQUEST_EVENT, title);
        if let Some(main) = app.get_webview_window("main") {
            let _ = main.unminimize();
            let _ = main.show();
            let _ = main.set_focus();
        }
    });
}

/// Key presses that type `text` (each UTF-16 unit as a Unicode "key", down then up).
fn unicode_inputs(text: &str) -> Vec<INPUT> {
    text.encode_utf16()
        .flat_map(|unit| [key(VIRTUAL_KEY(0), unit, KEYEVENTF_UNICODE), key(VIRTUAL_KEY(0), unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP)])
        .collect()
}

fn tab_inputs() -> Vec<INPUT> {
    vec![key(VK_TAB, 0, KEYBD_EVENT_FLAGS(0)), key(VK_TAB, 0, KEYEVENTF_KEYUP)]
}

fn key(vk: VIRTUAL_KEY, scan: u16, flags: KEYBD_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 { ki: KEYBDINPUT { wVk: vk, wScan: scan, dwFlags: flags, time: 0, dwExtraInfo: 0 } },
    }
}

/// What to type: username, Tab, password; only the password if there is no username.
fn sequence(username: &str, password: &str) -> Vec<Vec<INPUT>> {
    let mut parts = Vec::new();
    if !username.is_empty() {
        parts.push(unicode_inputs(username));
        parts.push(tab_inputs());
    }
    parts.push(unicode_inputs(password));
    parts
}

/// Switches to `window` and types `parts`, checking before each part that it's still in front.
fn type_into(window: HWND, parts: &[Vec<INPUT>]) -> Result<(), String> {
    // SAFETY: Win32 calls on a window handle that may have closed meanwhile; each call then just
    // fails, which is checked. The INPUT slices are complete, valid keyboard events.
    unsafe {
        if !IsWindow(Some(window)).as_bool() {
            return Err("The window to type into has closed.".into());
        }
        let _ = SetForegroundWindow(window);
        let start = Instant::now();
        while GetForegroundWindow() != window {
            if start.elapsed() > SWITCH_TIMEOUT {
                return Err("Windows didn't switch back to the window, so DLOCK typed nothing.".into());
            }
            thread::sleep(Duration::from_millis(50));
        }
        for part in parts {
            if GetForegroundWindow() != window {
                return Err("Another window came to the front, so DLOCK stopped typing.".into());
            }
            if SendInput(part, size_of::<INPUT>() as i32) as usize != part.len() {
                return Err("Windows blocked the typing.".into());
            }
            // Gives the app time to handle the keys before checking the window again.
            thread::sleep(Duration::from_millis(30));
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn auto_type_status(state: State<'_, AutoTypeState>) -> Result<AutoTypeStatus, String> {
    let problem = state.problem.lock().map_err(|_| unavailable())?.clone();
    Ok(AutoTypeStatus { hotkey: HOTKEY_LABEL, problem })
}

/// The title of the window waiting to be typed into, if any (the UI asks after unlocking).
#[tauri::command]
pub async fn pending_auto_type(state: State<'_, AutoTypeState>) -> Result<Option<String>, String> {
    Ok(state.target.lock().map_err(|_| unavailable())?.as_ref().map(|target| target.title.clone()))
}

#[tauri::command]
pub async fn cancel_auto_type(state: State<'_, AutoTypeState>) -> Result<(), String> {
    *state.target.lock().map_err(|_| unavailable())? = None;
    Ok(())
}

/// Types entry `id`'s username and password into the window from the last hotkey press.
#[tauri::command]
pub async fn auto_type(app: AppHandle, state: State<'_, AutoTypeState>, id: String) -> Result<(), String> {
    let target = state
        .target
        .lock()
        .map_err(|_| unavailable())?
        .take()
        .ok_or_else(|| format!("Press {HOTKEY_LABEL} in the app to type into first."))?;
    let parts = {
        let session = SESSION.session()?;
        let vault = session.vault().map_err(|err| err.to_string())?;
        let username = entries::entry_details(vault, &id).map_err(|err| err.to_string())?.username;
        let password = entries::entry_password(vault, &id).map_err(|err| err.to_string())?;
        sequence(&username, &password)
    };
    SESSION.note_activity()?;
    if let Some(main) = app.get_webview_window("main") {
        let _ = main.minimize();
    }
    tauri::async_runtime::spawn_blocking(move || type_into(HWND(target.window as *mut _), &parts))
        .await
        .map_err(|err| err.to_string())?
}

fn unavailable() -> String {
    "internal error: auto-type state is unavailable".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(inputs: &[INPUT]) -> Vec<(u16, u16, u32)> {
        // SAFETY: every INPUT built here is a keyboard event.
        inputs.iter().map(|input| unsafe { (input.Anonymous.ki.wVk.0, input.Anonymous.ki.wScan, input.Anonymous.ki.dwFlags.0) }).collect()
    }

    #[test]
    fn text_is_typed_as_unicode_key_down_and_up() {
        assert_eq!(typed(&unicode_inputs("a!")), [(0, 97, 4), (0, 97, 6), (0, 33, 4), (0, 33, 6)]);
    }

    #[test]
    fn characters_outside_the_basic_range_take_two_units() {
        assert_eq!(unicode_inputs("é😀").len(), 2 + 4);
    }

    #[test]
    fn the_sequence_is_username_tab_password() {
        let parts = sequence("test@example.com", "Test123!");
        assert_eq!(parts.len(), 3);
        assert_eq!(typed(&parts[1]), [(VK_TAB.0, 0, 0), (VK_TAB.0, 0, 2)]);
        assert_eq!(parts[2].len(), "Test123!".len() * 2);
    }

    #[test]
    fn without_a_username_only_the_password_is_typed() {
        assert_eq!(sequence("", "Test123!").len(), 1);
    }
}
