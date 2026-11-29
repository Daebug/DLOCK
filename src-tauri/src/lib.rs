mod breach;
mod clipboard;
mod commands;
mod import;
mod share;
mod shared;
mod sync;

#[cfg(target_os = "android")]
mod android_bridge;
#[cfg(windows)]
mod autotype;
#[cfg(windows)]
mod backup;
#[cfg(windows)]
mod browser;
#[cfg(windows)]
mod browser_pipe;
#[cfg(windows)]
mod windows_events;
#[cfg(windows)]
mod windows_hello;

use breach::BreachState;
use clipboard::ClipboardState;
use commands::VaultState;
use import::ImportState;
use share::ShareState;
use sync::SyncState;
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
            app.manage(BreachState::default());
            app.manage(ShareState::default());
            app.manage(ImportState::new(dir.join(IMPORT_REMINDER_FILE_NAME)));
            app.manage(SyncState::new(&dir, dir.join(shared::VAULT_FILE_NAME)));
            let handle = app.handle().clone();
            shared::SESSION.set_on_lock(move || {
                handle.state::<ImportState>().clear();
                handle.state::<BreachState>().clear();
                // A share QR stops working and a received or opened share is dropped.
                handle.state::<ShareState>().clear();
                // A pairing QR on screen stops working, and a first-sync preview (the laptop's
                // decrypted vault) is dropped, when the vault locks.
                let _ = handle.state::<SyncState>().forget_pending();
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
                sync::start(app.handle().clone());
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
            commands::list_deleted,
            commands::restore_entry,
            commands::purge_entry,
            commands::empty_recently_deleted,
            commands::security_audit,
            breach::check_leaked_passwords,
            breach::leaked_passwords,
            share::prepare_share,
            share::show_share_qr,
            share::share_status,
            share::scan_share_qr,
            share::preview_share,
            share::add_shared_entries,
            share::cancel_share,
            #[cfg(windows)]
            share::save_share_file,
            #[cfg(windows)]
            share::open_share_file,
            commands::generate_password,
            commands::copy_field,
            commands::decode_qr_image,
            import::choose_import_file,
            import::preview_import,
            import::run_import,
            import::cancel_import,
            import::import_leftover,
            import::delete_import_file,
            import::export_csv,
            sync::confirm_pairing,
            sync::start_pairing,
            sync::pairing_request,
            sync::stop_pairing,
            sync::list_devices,
            sync::remove_device,
            sync::pair_with_laptop,
            sync::paired_laptop,
            sync::get_vault_from_laptop,
            sync::send_vault_to_laptop,
            sync::sync_now,
            sync::prepare_join,
            sync::apply_join,
            sync::cancel_join,
            sync::forget_laptop,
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
            #[cfg(windows)]
            backup::backup_to_drive,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                clipboard::clear_copy(app, None);
            }
        });
}
