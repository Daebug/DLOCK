mod clipboard;
mod commands;
mod import;
mod shared;

#[cfg(target_os = "android")]
mod android_bridge;
#[cfg(windows)]
mod autotype;
#[cfg(windows)]
mod browser;
#[cfg(windows)]
mod browser_pipe;
#[cfg(windows)]
mod windows_events;
#[cfg(windows)]
mod windows_hello;

use clipboard::ClipboardState;
use commands::VaultState;
use import::ImportState;
use tauri::{Emitter, Manager, RunEvent};
use zeroizing_alloc::ZeroAlloc;

/// Overwrites every block of heap memory with zeros when it is freed, so decrypted vault data and
/// password copies don't linger after use (keepass only wipes protected fields itself). Declared
/// here because this crate is both the Android shared library and linked into the Windows exe.
#[global_allocator]
static ALLOC: ZeroAlloc<std::alloc::System> = ZeroAlloc(std::alloc::System);

/// File in the same folder that remembers the path (only) of the last imported CSV.
const IMPORT_REMINDER_FILE_NAME: &str = "import-csv-path.txt";
/// Event the UI receives when the vault was locked (by auto-lock, the Lock button or Android).
const VAULT_LOCKED_EVENT: &str = "vault-locked";

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_dlock_android::init())
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            shared::SESSION.init(&dir)?;
            app.manage(VaultState(&shared::SESSION));
            app.manage(ClipboardState::default());
            app.manage(ImportState::new(dir.join(IMPORT_REMINDER_FILE_NAME)));
            let handle = app.handle().clone();
            shared::SESSION.set_on_lock(move || {
                handle.state::<ImportState>().clear();
                clipboard::clear_copy(&handle, None);
                // The UI re-reads the status when it becomes visible, so a missed event is harmless.
                let _ = handle.emit(VAULT_LOCKED_EVENT, ());
            });
            shared::SESSION.start_checker();
            #[cfg(windows)]
            {
                app.manage(browser::Browsers::load(dir.join(browser::BROWSERS_FILE_NAME)));
                app.manage(windows_hello::HelloState::default());
                app.manage(autotype::AutoTypeState::default());
                if let Some(window) = app.get_webview_window("main") {
                    let hwnd = window.hwnd()?;
                    windows_events::watch(hwnd);
                    autotype::register(app.handle(), hwnd);
                }
                browser_pipe::start(app.handle().clone());
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::vault_status,
            commands::create_vault,
            commands::unlock_vault,
            commands::lock_vault,
            commands::note_activity,
            commands::get_settings,
            commands::save_settings,
            commands::list_entries,
            commands::get_entry,
            commands::reveal_password,
            commands::get_otp_code,
            commands::list_otp_codes,
            commands::create_entry,
            commands::update_entry,
            commands::delete_entry,
            commands::generate_password,
            commands::copy_field,
            commands::decode_qr_image,
            import::choose_import_file,
            import::preview_import,
            import::run_import,
            import::cancel_import,
            import::import_leftover,
            import::delete_import_file,
            #[cfg(windows)]
            browser::pending_browser_approval,
            #[cfg(windows)]
            browser::answer_browser_approval,
            #[cfg(windows)]
            browser::list_browsers,
            #[cfg(windows)]
            browser::remove_browser,
            #[cfg(windows)]
            windows_hello::quick_unlock_status,
            #[cfg(windows)]
            windows_hello::quick_unlock,
            #[cfg(windows)]
            windows_hello::enable_quick_unlock,
            #[cfg(windows)]
            windows_hello::disable_quick_unlock,
            #[cfg(windows)]
            windows_hello::after_master_unlock,
            #[cfg(windows)]
            autotype::auto_type_status,
            #[cfg(windows)]
            autotype::pending_auto_type,
            #[cfg(windows)]
            autotype::cancel_auto_type,
            #[cfg(windows)]
            autotype::auto_type,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                clipboard::clear_copy(app, None);
            }
        });
}
