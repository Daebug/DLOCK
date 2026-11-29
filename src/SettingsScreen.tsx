import { useEffect, useState } from "react";
import { autofillStatus, AutofillStatus, openAutofillSettings, requestNotifications } from "./androidPlugin";
import { autoTypeStatus, AutoTypeStatus } from "./autoType";
import { BrowsersStatus, listBrowsers, removeBrowser } from "./browsers";
import { isAndroid } from "./platform";
import {
  disableQuickUnlock,
  enableQuickUnlock,
  QUICK_UNLOCK_NAME,
  quickUnlockStatus,
  QuickUnlockStatus,
} from "./quickUnlock";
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
  const [browsers, setBrowsers] = useState<BrowsersStatus | null>(null);
  const [autoType, setAutoType] = useState<AutoTypeStatus | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getSettings().then(setSettings, (err) => setError(String(err)));
    quickUnlockStatus().then(setFingerprint, (err) => setError(String(err)));
    if (!isAndroid) {
      listBrowsers().then(setBrowsers, (err) => setError(String(err)));
      autoTypeStatus().then(setAutoType, (err) => setError(String(err)));
      return;
    }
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

  async function forgetBrowser(keyHash: string) {
    setSaving(true);
    setError(null);
    try {
      await removeBrowser(keyHash);
      setBrowsers(await listBrowsers());
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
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
   * Turning on asks for a fingerprint / Windows Hello first (which keeps the encrypted master
   * password) and only then saves the setting; turning off saves the setting, then deletes the
   * encrypted copy and key.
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

          <label className="field">
            {isAndroid ? "Lock when DLOCK is in the background" : "Lock when DLOCK is minimised"}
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
            {isAndroid ? "Lock when the screen turns off" : "Lock when Windows locks or goes to sleep"}
          </label>

          <p className="hint">
            Locking clears DLOCK's copy from the clipboard. Settings apply to this device only.
          </p>
        </section>
      )}

      {browsers && (
        <section className="settings-section">
          <h3>Browsers</h3>
          {browsers.problem && <p className="code-error">{browsers.problem}</p>}
          {browsers.browsers.length === 0 ? (
            <p className="hint">No browser is connected. DLOCK asks you the first time its extension connects.</p>
          ) : (
            browsers.browsers.map((browser) => (
              <div className="value-row" key={browser.keyHash}>
                <span>
                  {browser.name}
                  <span className="hint"> · added {new Date(browser.added * 1000).toLocaleDateString()}</span>
                </span>
                <button
                  type="button"
                  className="link-button"
                  onClick={() => void forgetBrowser(browser.keyHash)}
                  disabled={saving}
                >
                  Remove
                </button>
              </div>
            ))
          )}
        </section>
      )}

      {autoType && (
        <section className="settings-section">
          <h3>Auto-type</h3>
          {autoType.problem ? (
            <p className="code-error">{autoType.problem}</p>
          ) : (
            <p>
              In any app, click into the username field and press <strong>{autoType.hotkey}</strong>, then pick the
              entry: DLOCK types the username, Tab and the password.
            </p>
          )}
          <p className="hint">Windows doesn't let DLOCK type into apps running as administrator.</p>
        </section>
      )}

      {settings && fingerprint && (
        <section className="settings-section">
          <h3>{isAndroid ? "Fingerprint unlock" : "Windows Hello"}</h3>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={settings.quickUnlock}
              onChange={(event) => void changeFingerprint(event.target.checked)}
              disabled={saving || (!settings.quickUnlock && !fingerprint.biometric)}
            />
            Unlock with {QUICK_UNLOCK_NAME}
          </label>
          {!fingerprint.biometric && (
            <p className="hint">
              {isAndroid
                ? "Set up a fingerprint in Android's settings first. Face unlock on most phones isn't secure enough to protect the vault."
                : "Set up Windows Hello (face, fingerprint or PIN) in Windows Settings → Accounts → Sign-in options first."}
            </p>
          )}
          {settings.quickUnlock && fingerprint.state === "needsMasterPassword" && (
            <p className="hint">
              Unlock with {QUICK_UNLOCK_NAME} works again after your next unlock with the master password.
            </p>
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
            {isAndroid
              ? "The master password is also needed after the phone restarts and when fingerprints change."
              : "The master password is also needed every time DLOCK starts. Turning this on asks Windows Hello two or three times, to set it up and check it can protect the vault on this PC."}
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
