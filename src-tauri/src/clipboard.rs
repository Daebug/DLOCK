//! Copies entry fields to the system clipboard and clears them again after a while.
//!
//! Copies use the clipboard plugin's `write_secret`: Windows keeps them out of clipboard history
//! and cloud clipboard, and Android 13+ marks them sensitive (hidden in the copy preview). DLOCK
//! clears the clipboard after [`CLEAR_AFTER`], on lock and on exit — but only while it still holds
//! what DLOCK copied, so something the user copied afterwards is left alone.

use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use dlock_core::{ExposeSecret, SecretString};
use tauri::{AppHandle, Manager, Runtime};
use tauri_plugin_clipboard_manager::ClipboardExt;

pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

/// What DLOCK last put on the clipboard. Each copy gets a new number, so only the timer of the
/// latest copy clears it.
#[derive(Default)]
pub struct ClipboardState(Mutex<Copies>);

#[derive(Default)]
struct Copies {
    count: u64,
    last: Option<Copied>,
}

struct Copied {
    number: u64,
    /// Kept to recognise our copy on the clipboard; wiped from memory when dropped.
    text: SecretString,
}

/// Puts `text` on the clipboard and starts its clear timer.
pub fn copy_secret<R: Runtime>(app: &AppHandle<R>, text: String) -> Result<(), String> {
    app.clipboard()
        .write_secret(text.as_str())
        .map_err(|_| "could not copy to the clipboard".to_string())?;

    let number = {
        let state = app.state::<ClipboardState>();
        let mut copies = state.0.lock().map_err(|_| "internal error: clipboard state is unavailable".to_string())?;
        copies.count += 1;
        let number = copies.count;
        copies.last = Some(Copied { number, text: SecretString::from(text) });
        number
    };

    let app = app.clone();
    thread::spawn(move || {
        thread::sleep(CLEAR_AFTER);
        clear_copy(&app, Some(number));
    });
    Ok(())
}

/// Clears the clipboard if it still holds DLOCK's last copy. With `only`, it acts only if that
/// copy is the given one (a timer for an older copy does nothing).
pub fn clear_copy<R: Runtime>(app: &AppHandle<R>, only: Option<u64>) {
    let state = app.state::<ClipboardState>();
    let Ok(mut copies) = state.0.lock() else {
        return;
    };
    let Some(copied) = copies.last.as_ref() else {
        return;
    };
    if only.is_some_and(|number| number != copied.number) {
        return;
    }

    let still_ours = match app.clipboard().read_text() {
        Ok(current) => current == copied.text.expose_secret(),
        // Desktop: the clipboard holds something that isn't text, so the user replaced our copy.
        #[cfg(desktop)]
        Err(_) => false,
        // Android doesn't let apps read the clipboard from the background, so DLOCK can't tell:
        // clear it to be safe.
        #[cfg(mobile)]
        Err(_) => true,
    };
    if still_ours {
        // Nothing more can be done if clearing fails; the copy can't be retried later either.
        let _ = app.clipboard().clear();
    }
    copies.last = None;
}
