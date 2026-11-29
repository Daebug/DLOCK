//! The leak check's network part (off by default): asks Have I Been Pwned's Pwned Passwords range
//! API about each password's 5-character SHA-1 prefix over HTTPS, with padded answers. Only runs
//! when the user taps "Check for leaked passwords" with the setting on. The results stay in memory
//! until the vault locks.

use std::sync::Mutex;
use std::time::Duration;

use dlock_core::breach::{self, Leak, LeakRow};
use tauri::{AppHandle, Manager, State};

use crate::commands::VaultState;

/// The range API; the 5-character prefix is appended.
const RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";
/// Longest wait for the whole check of one prefix (connect, TLS, answer).
const TIMEOUT: Duration = Duration::from_secs(15);
const UNREACHABLE: &str = "Couldn't reach the leak check service. Check the internet connection and try again.";

/// The last check's leaks, until the vault locks.
#[derive(Default)]
pub struct BreachState(Mutex<Option<Vec<Leak>>>);

impl BreachState {
    /// Forgets the results (on lock).
    pub fn clear(&self) {
        if let Ok(mut leaks) = self.0.lock() {
            *leaks = None;
        }
    }
}

/// Checks every password against the breach data and returns the leaked ones (entry ids and
/// counts). Refused unless the setting is on. The vault stays usable meanwhile: the network calls
/// run without holding the session.
#[tauri::command]
pub async fn check_leaked_passwords(app: AppHandle) -> Result<Vec<LeakRow>, String> {
    let shared = app.state::<VaultState>().0;
    if !shared.settings()?.breach_check {
        return Err("Turn on \"Check for leaked passwords\" in Settings first.".into());
    }
    let candidates = breach::candidates(shared.session()?.vault().map_err(|err| err.to_string())?);
    let leaks = tauri::async_runtime::spawn_blocking(move || {
        let agent = agent();
        breach::check(&candidates, |prefix| fetch_range(&agent, prefix))
    })
    .await
    .map_err(|_| "internal error: the task stopped unexpectedly".to_string())?
    .map_err(|()| UNREACHABLE.to_string())?;

    let session = shared.session()?;
    let rows = breach::still_current(session.vault().map_err(|err| err.to_string())?, &leaks);
    let state = app.state::<BreachState>();
    *state.0.lock().map_err(|_| "internal error: leak check state is unavailable".to_string())? = Some(leaks);
    Ok(rows)
}

/// The last check's leaked passwords that entries still use, or `None` if there was no check since
/// the vault was unlocked.
#[tauri::command]
pub async fn leaked_passwords(
    state: State<'_, VaultState>,
    breach: State<'_, BreachState>,
) -> Result<Option<Vec<LeakRow>>, String> {
    let session = state.session()?;
    let vault = session.vault().map_err(|err| err.to_string())?;
    let leaks = breach.0.lock().map_err(|_| "internal error: leak check state is unavailable".to_string())?;
    Ok(leaks.as_ref().map(|leaks| breach::still_current(vault, leaks)))
}

/// An HTTPS-only client (rustls, Mozilla's root certificates bundled) that follows no redirects.
fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(TIMEOUT))
        .build()
        .into()
}

/// One range request. Errors carry no detail: the prefix and the answer are never logged or shown.
fn fetch_range(agent: &ureq::Agent, prefix: &str) -> Result<String, ()> {
    agent
        .get(format!("{RANGE_URL}{prefix}"))
        .header("Add-Padding", "true")
        .call()
        .and_then(|mut response| response.body_mut().read_to_string())
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Goes online (ignored by default): asks the real API about the documentation's example prefix
    /// (SHA-1 of the fake "P@ssw0rd" starts with 21BD1) and expects that password among the answers,
    /// plus padding. Run with `cargo test -p dlock -- --ignored real_api`.
    #[test]
    #[ignore]
    fn real_api_answers_for_a_known_prefix() {
        let body = fetch_range(&agent(), "21BD1").expect("the API answers");
        let known = breach::parse_range(&body);
        assert!(known.get("2DC183F740EE76F27B78EB39C8AD972A757").is_some_and(|count| *count > 0));
        assert!(body.lines().any(|line| line.trim_end().ends_with(":0")), "padded answer");
    }
}
