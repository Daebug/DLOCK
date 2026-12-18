//! DLOCK core logic, independent of the app shell (Tauri) so it can be tested with `cargo test`.

pub mod audit;
pub mod autofill;
pub mod autolock;
pub mod breach;
pub mod entries;
pub mod export;
pub mod generator;
pub mod import;
pub mod join;
pub mod merge;
pub mod pairing;
pub mod passkey;
pub mod qr;
pub mod session;
pub mod settings;
pub mod share;
pub mod sync_link;
pub mod totp;
pub mod vault;
pub mod vault_file;

/// The secret-string type the session takes (and its read access), re-exported so the app needs
/// no extra dependency.
pub use secrecy::{ExposeSecret, SecretString};
/// Wipes a value (e.g. a password copy) from memory when dropped; re-exported like the above.
pub use secrecy::zeroize::Zeroizing;
/// The decrypted vault type, re-exported so the app needs no direct `keepass` dependency.
pub use keepass::Database;
