//! Helpers shared by the integration tests. All data is fake.

use dlock_core::vault::KdfParams;

pub const PASSWORD: &str = "Test123!";

/// Cheap KDF settings so tests run fast; real vaults use `KdfParams::default()` or tuned values.
pub fn fast_kdf() -> KdfParams {
    KdfParams {
        iterations: 1,
        memory_bytes: 1024 * 1024,
        parallelism: 1,
    }
}
