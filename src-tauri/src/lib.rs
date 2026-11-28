mod clipboard;
mod commands;
mod import;

use std::sync::Mutex;

use clipboard::ClipboardState;
use commands::VaultState;
use dlock_core::session::Session;
use import::ImportState;
use tauri::{Manager, RunEvent};
use zeroizing_alloc::ZeroAlloc;

/// Overwrites every block of heap memory with zeros when it is freed, so decrypted vault data and
/// password copies don't linger after use (keepass only wipes protected fields itself). Declared
/// here because this crate is both the Android shared library and linked into the Windows exe.
#[global_allocator]
static ALLOC: ZeroAlloc<std::alloc::System> = ZeroAlloc(std::alloc::System);

/// File name of the vault inside the app's private data folder.
const VAULT_FILE_NAME: &str = "vault.kdbx";
/// File in the same folder that remembers the path (only) of the last imported CSV.
const IMPORT_REMINDER_FILE_NAME: &str = "import-csv-path.txt";

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            app.manage(VaultState(Mutex::new(Session::locked(dir.join(VAULT_FILE_NAME)))));
            app.manage(ClipboardState::default());
            app.manage(ImportState::new(dir.join(IMPORT_REMINDER_FILE_NAME)));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::vault_status,
            commands::create_vault,
            commands::unlock_vault,
            commands::lock_vault,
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
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                clipboard::clear_copy(app, None);
            }
        });
}
