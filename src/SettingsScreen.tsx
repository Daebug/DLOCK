import { useEffect, useState } from "react";
import {
  autofillStatus,
  AutofillStatus,
  disableQuickUnlock,
  enableQuickUnlock,
  openAutofillSettings,
  quickUnlockStatus,
  QuickUnlockStatus,
  requestNotifications,
} from "./androidPlugin";
import { isAndroid } from "./platform";
import {
  BACKGROUND_LOCK_SECONDS,
  choicesWith,
  daysLabel,
  IDLE_LOCK_MINUTES,
  MASTER_PASSWORD_DAYS,
  minutesLabel,
  secondsLabel,
} from "./settingsValues";
import { getSettings, saveSettings, Settings } from "./vault";

interface SettingsScreenProps {
  onClose: () => void;
}

/** This device's settings. Each change is saved right away (Rust checks the values). */
export function SettingsScreen({ onClose }: SettingsScreenProps) {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [fingerprint, setFingerprint] = useState<QuickUnlockStatus | null>(null);
  const [autofill, setAutofill] = useState<AutofillStatus | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getSettings().then(setSettings, (err) => setError(String(err)));
    if (!isAndroid) return;
    quickUnlockStatus().then(setFingerprint, (err) => setError(String(err)));
    const refreshAutofill = () => autofillStatus().then(setAutofill, (err) => setError(String(err)));
    void refreshAutofill();
    // Coming back from Android's settings: show what changed there.
    function handleVisibility() {
      if (document.visibilityState === "visible") void refreshAutofill();
    }
    document.addEventListener("visibilitychange", handleVisibility);
    return () => document.removeEventListener("visibilitychange", handleVisibility);
  }, []);

  async function askForNotifications() {
    setError(null);
    try {
      setAutofill(await requestNotifications());
    } catch (err) {
      setError(String(err));
    }
  }

  async function change(next: Settings) {
    const previous = settings;
    setSettings(next);
    setSaving(true);
    setError(null);
    try {
      await saveSettings(next);
    } catch (err) {
      setSettings(previous);
      setError(String(err));
    } finally {
      setSaving(false);
    }
  }

  /**
   * Turning on asks for a fingerprint first (which saves the encrypted master password) and only
   * then saves the setting; turning off saves the setting, then deletes the saved copy and key.
   */
  async function changeFingerprint(on: boolean) {
    if (!settings) return;
    setSaving(true);
    setError(null);
    try {
      if (on) {
        if (!(await enableQuickUnlock())) return;
        try {
          await saveSettings({ ...settings, quickUnlock: true });
        } catch (err) {
          await disableQuickUnlock();
          throw err;
        }
      } else {
        await saveSettings({ ...settings, quickUnlock: false });
        await disableQuickUnlock();
      }
      setSettings({ ...settings, quickUnlock: on });
    } catch (err) {
      setError(String(err));
    } finally {
      quickUnlockStatus().then(setFingerprint, (err) => setError(String(err)));
      setSaving(false);
    }
  }

  return (
    <div className="entry-details settings-screen">
      <button type="button" className="link-button" onClick={onClose}>
        ‹ All entries
      </button>
      <h2>Settings</h2>

      {settings && (
        <section className="settings-section">
          <h3>Auto-lock</h3>
          <label className="field">
            Lock after inactivity
            <select
              value={settings.idleLockMinutes}
              onChange={(event) => void change({ ...settings, idleLockMinutes: Number(event.target.value) })}
              disabled={saving}
            >
              {choicesWith(IDLE_LOCK_MINUTES, settings.idleLockMinutes).map((minutes) => (
                <option key={minutes} value={minutes}>
                  {minutesLabel(minutes)}
                </option>
              ))}
            </select>
          </label>

          {isAndroid && (
            <>
              <label className="field">
                Lock when DLOCK is in the background
                <select
                  value={settings.backgroundLockSeconds}
                  onChange={(event) =>
                    void change({ ...settings, backgroundLockSeconds: Number(event.target.value) })
                  }
                  disabled={saving}
                >
                  {choicesWith(BACKGROUND_LOCK_SECONDS, settings.backgroundLockSeconds).map((seconds) => (
                    <option key={seconds} value={seconds}>
                      {secondsLabel(seconds)}
                    </option>
                  ))}
                </select>
              </label>
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={settings.lockOnScreenOff}
                  onChange={(event) => void change({ ...settings, lockOnScreenOff: event.target.checked })}
                  disabled={saving}
                />
                Lock when the screen turns off
              </label>
            </>
          )}

          <p className="hint">
            Locking clears DLOCK's copy from the clipboard. Settings apply to this device only.
          </p>
        </section>
      )}

      {settings && isAndroid && fingerprint && (
        <section className="settings-section">
          <h3>Fingerprint unlock</h3>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={settings.quickUnlock}
              onChange={(event) => void changeFingerprint(event.target.checked)}
              disabled={saving || (!settings.quickUnlock && !fingerprint.biometric)}
            />
            Unlock with fingerprint
          </label>
          {!fingerprint.biometric && (
            <p className="hint">
              Set up a fingerprint in Android's settings first. Face unlock on most phones isn't secure
              enough to protect the vault.
            </p>
          )}
          {settings.quickUnlock && fingerprint.state === "needsMasterPassword" && (
            <p className="hint">Fingerprint unlock works again after your next unlock with the master password.</p>
          )}
          <label className="field">
            Ask for the master password
            <select
              value={settings.masterPasswordDays}
              onChange={(event) => void change({ ...settings, masterPasswordDays: Number(event.target.value) })}
              disabled={saving}
            >
              {choicesWith(MASTER_PASSWORD_DAYS, settings.masterPasswordDays).map((days) => (
                <option key={days} value={days}>
                  {daysLabel(days)}
                </option>
              ))}
            </select>
          </label>
          <p className="hint">
            The master password is also needed after the phone restarts and when fingerprints change.
          </p>
        </section>
      )}

      {isAndroid && autofill && (
        <section className="settings-section">
          <h3>Autofill</h3>
          <p>{autofill.enabled ? "DLOCK fills passwords and 2FA codes in apps and browsers." : "DLOCK autofill is off."}</p>
          <div className="form-buttons">
            <button type="button" className="secondary-button" onClick={() => void openAutofillSettings()}>
              {autofill.enabled ? "Change autofill service" : "Turn on DLOCK autofill"}
            </button>
          </div>
          <p>
            {autofill.notifications
              ? "DLOCK may tell you when it copies a 2FA code (the code is never shown)."
              : "Allow notifications so DLOCK can tell you when it copies a 2FA code."}
          </p>
          {!autofill.notifications && (
            <div className="form-buttons">
              <button type="button" className="secondary-button" onClick={() => void askForNotifications()}>
                Allow notifications
              </button>
            </div>
          )}
          <h4>Chrome</h4>
          <ol className="import-steps">
            <li>Turn on DLOCK autofill above.</li>
            <li>In Chrome, open ⋮ → Settings → Autofill services.</li>
            <li>Choose "Autofill using another service", then close and reopen Chrome.</li>
            <li>On a login page, tap the username field and pick an entry (or "Unlock DLOCK").</li>
          </ol>
          <p className="hint">
            Apps: DLOCK suggests entries remembered for the app. Otherwise pick "Choose from DLOCK…" and tick
            "Remember for this app". Websites match the entry's URL, including its subdomains.
          </p>
        </section>
      )}

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}
