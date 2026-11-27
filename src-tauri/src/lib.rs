mod commands;

use std::sync::Mutex;

use commands::VaultState;
use dlock_core::session::Session;
use tauri::Manager;
use zeroizing_alloc::ZeroAlloc;

/// Overwrites every block of heap memory with zeros when it is freed, so decrypted vault data and
/// password copies don't linger after use (keepass only wipes protected fields itself). Declared
/// here because this crate is both the Android shared library and linked into the Windows exe.
#[global_allocator]
static ALLOC: ZeroAlloc<std::alloc::System> = ZeroAlloc(std::alloc::System);

/// File name of the vault inside the app's private data folder.
const VAULT_FILE_NAME: &str = "vault.kdbx";

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            app.manage(VaultState(Mutex::new(Session::locked(dir.join(VAULT_FILE_NAME)))));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::vault_status,
            commands::create_vault,
            commands::unlock_vault,
            commands::lock_vault,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
