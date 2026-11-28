//! DLOCK core logic, independent of the app shell (Tauri) so it can be tested with `cargo test`.

pub mod autofill;
pub mod autolock;
pub mod entries;
pub mod generator;
pub mod import;
pub mod qr;
pub mod session;
pub mod settings;
pub mod totp;
pub mod vault;
pub mod vault_file;

/// The secret-string type the session takes (and its read access), re-exported so the app needs
/// no extra dependency.
pub use secrecy::{ExposeSecret, SecretString};
