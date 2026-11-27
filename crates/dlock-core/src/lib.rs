//! DLOCK core logic, independent of the app shell (Tauri) so it can be tested with `cargo test`.

pub mod session;
pub mod vault;
pub mod vault_file;

/// The master password type the session takes, re-exported so the app needs no extra dependency.
pub use secrecy::SecretString;
