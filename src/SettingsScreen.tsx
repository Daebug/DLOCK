import { useEffect, useState } from "react";
import {
  AutofillStatus,
  autofillStatus,
  openAutofillSettings,
  openPasskeySettings,
  passkeysSupported,
  requestNotifications,
} from "./androidPlugin";
import { autoTypeStatus, AutoTypeStatus } from "./autoType";
import { backupToDrive } from "./backup";
import { EmergencySheet } from "./EmergencySheet";
import { ExportCsv } from "./ExportCsv";
import { BrowsersStatus, listBrowsers, removeBrowser } from "./browsers";
import { FirstSync } from "./FirstSync";
import { PairingPanel } from "./PairingPanel";
import { PairLaptop } from "./PairLaptop";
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
  keepDaysLabel,
  MASTER_PASSWORD_DAYS,
  minutesLabel,
  RECENTLY_DELETED_DAYS,
  secondsLabel,
} from "./settingsValues";
import {
  Device,
  DevicesStatus,
  forgetLaptop,
  listDevices,
  pairedLaptop,
  removeDevice,
  sendVaultToLaptop,
  summaryText,
  syncNow,
} from "./sync";
import { getSettings, saveSettings, Settings } from "./vault";

interface SettingsScreenProps {
  onClose: () => void;
  /** A CSV was exported (the app then shows its warning). */
  onExported: () => void;
}

/** This device's settings. Each change is saved right away (Rust checks the values). */
export function SettingsScreen({ onClose, onExported }: SettingsScreenProps) {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [fingerprint, setFingerprint] = useState<QuickUnlockStatus | null>(null);
  const [autofill, setAutofill] = useState<AutofillStatus | null>(null);
  const [browsers, setBrowsers] = useState<BrowsersStatus | null>(null);
  const [autoType, setAutoType] = useState<AutoTypeStatus | null>(null);
  const [devices, setDevices] = useState<DevicesStatus | null>(null);
  const [laptop, setLaptop] = useState<Device | null | undefined>(undefined);
  const [pairing, setPairing] = useState(false);
  const [joining, setJoining] = useState(false);
  const [showSheet, setShowSheet] = useState(false);
  // Android 14+ only: DLOCK can be a passkey provider.
  const [passkeys, setPasskeys] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    getSettings().then(setSettings, (err) => setError(String(err)));
    quickUnlockStatus().then(setFingerprint, (err) => setError(String(err)));
    refreshDevices();
    if (!isAndroid) {
      listBrowsers().then(setBrowsers, (err) => setError(String(err)));
      autoTypeStatus().then(setAutoType, (err) => setError(String(err)));
      return;
    }
    passkeysSupported().then(setPasskeys, (err) => setError(String(err)));
    const refreshAutofill = () => autofillStatus().then(setAutofill, (err) => setError(String(err)));
    void refreshAutofill();
    // Coming back from Android's settings: show what changed there.
    function handleVisibility() {
      if (document.visibilityState === "visible") void refreshAutofill();
    }
    document.addEventListener("visibilitychange", handleVisibility);
    return () => document.removeEventListener("visibilitychange", handleVisibility);
  }, []);

  /** The laptop's paired phones, or the phone's paired laptop. */
  function refreshDevices() {
    if (isAndroid) pairedLaptop().then(setLaptop, (err) => setError(String(err)));
    else listDevices().then(setDevices, (err) => setError(String(err)));
  }

  /** Windows: saves a checked copy of the vault to a drive the user picks. */
  async function backUp() {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const saved = await backupToDrive();
      if (saved) setNotice(`Backup saved and checked: ${saved}`);
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  }

  /** Phone: merges with the laptop both ways, or starts the first sync (join). */
  async function sync() {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const outcome = await syncNow();
      if (outcome.kind === "needsJoin") setJoining(true);
      else setNotice(`Synced with the laptop: ${summaryText(outcome.summary)}.`);
      refreshDevices();
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  }

  /** Laptop: removes a phone (`id`), or phone: forgets the laptop (no `id`). */
  async function unpair(id?: string) {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      await (id === undefined ? forgetLaptop() : removeDevice(id));
      refreshDevices();
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  }

  /** Phone, after losing the laptop: sends this phone's vault to the newly paired laptop. */
  async function sendVault() {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      await sendVaultToLaptop();
      setNotice("The vault was sent. Unlock it on the laptop with your master password.");
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  }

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

  if (showSheet) return <EmergencySheet onClose={() => setShowSheet(false)} />;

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

      {settings && (
        <section className="settings-section">
          <h3>Recently Deleted</h3>
          <label className="field">
            Delete for good after
            <select
              value={settings.recentlyDeletedDays}
              onChange={(event) => void change({ ...settings, recentlyDeletedDays: Number(event.target.value) })}
              disabled={saving}
            >
              {choicesWith(RECENTLY_DELETED_DAYS, settings.recentlyDeletedDays).map((days) => (
                <option key={days} value={days}>
                  {keepDaysLabel(days)}
                </option>
              ))}
            </select>
          </label>
          <p className="hint">
            Checked each time you unlock. Entries deleted for good are also removed from your other devices at
            the next sync.
          </p>
        </section>
      )}

      {settings && (
        <section className="settings-section">
          <h3>Security</h3>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={settings.breachCheck}
              onChange={(event) => void change({ ...settings, breachCheck: event.target.checked })}
              disabled={saving}
            />
            Check for leaked passwords (online)
          </label>
          <p className="hint">
            Off by default, and the only thing in DLOCK that uses the internet. When you tap "Check for leaked
            passwords" in the Security section, DLOCK sends Have I Been Pwned (api.pwnedpasswords.com) the first
            5 characters of a fingerprint (SHA-1 hash) of each password, never the password itself, and compares
            the answer on this device.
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

      {devices && (
        <section className="settings-section">
          <h3>Devices</h3>
          {devices.problem && <p className="code-error">{devices.problem}</p>}
          {devices.devices.length === 0 ? (
            <p className="hint">No phone is paired. Paired phones sync with this laptop over your Wi-Fi.</p>
          ) : (
            devices.devices.map((device) => (
              <div className="value-row" key={device.id}>
                <span>
                  {device.name}
                  <span className="hint"> · {lastSyncLabel(device)}</span>
                </span>
                <button
                  type="button"
                  className="link-button"
                  onClick={() => void unpair(device.id)}
                  disabled={saving}
                >
                  Remove
                </button>
              </div>
            ))
          )}
          {pairing ? (
            <PairingPanel
              onPaired={() => {
                setPairing(false);
                refreshDevices();
              }}
              onCancel={() => setPairing(false)}
            />
          ) : (
            <div className="form-buttons">
              <button type="button" className="secondary-button" onClick={() => setPairing(true)}>
                Add a device
              </button>
            </div>
          )}
        </section>
      )}

      {isAndroid && laptop !== undefined && (
        <section className="settings-section">
          <h3>Sync</h3>
          {joining ? (
            <FirstSync
              onDone={(message) => {
                setJoining(false);
                setNotice(message);
                refreshDevices();
              }}
              onCancel={() => setJoining(false)}
            />
          ) : pairing ? (
            <PairLaptop
              onPaired={() => {
                setPairing(false);
                refreshDevices();
              }}
              onCancel={() => setPairing(false)}
            />
          ) : (
            <>
              <p>
                {laptop
                  ? `Paired with ${laptop.name} · ${lastSyncLabel(laptop)}.`
                  : "This phone isn't paired with a laptop yet."}
              </p>
              <div className="form-buttons">
                {laptop && (
                  <button type="button" className="primary-button" onClick={() => void sync()} disabled={saving}>
                    {saving ? "Working…" : "Sync now"}
                  </button>
                )}
                <button type="button" className="secondary-button" onClick={() => setPairing(true)} disabled={saving}>
                  {laptop ? "Pair again" : "Pair with laptop"}
                </button>
                {laptop && (
                  <button type="button" className="link-button" onClick={() => void unpair()} disabled={saving}>
                    Forget this laptop
                  </button>
                )}
              </div>
              <p className="hint">
                Open DLOCK on the laptop (unlocked) and use the same Wi-Fi. Each sync keeps backups of the vault on both
                devices.
              </p>
              {laptop && (
                <>
                  <p className="hint">
                    Lost the laptop? Install DLOCK on the new one, choose "Receive my vault from a phone", pair this
                    phone with it, then:
                  </p>
                  <div className="form-buttons">
                    <button type="button" className="secondary-button" onClick={() => void sendVault()} disabled={saving}>
                      Send my vault to this laptop
                    </button>
                  </div>
                </>
              )}
              {notice && <p>{notice}</p>}
            </>
          )}
        </section>
      )}

      {!isAndroid && (
        <section className="settings-section">
          <h3>Backup and export</h3>
          <p>
            Save a copy of the encrypted vault to a USB stick or external drive now and then, and keep the emergency
            sheet with it. The copy opens with your master password in DLOCK, KeePassXC or KeePassDX.
          </p>
          <div className="form-buttons">
            <button type="button" className="secondary-button" onClick={() => void backUp()} disabled={saving}>
              Back up to a drive…
            </button>
            <button type="button" className="secondary-button" onClick={() => setShowSheet(true)} disabled={saving}>
              Emergency sheet
            </button>
          </div>
          {notice && <p>{notice}</p>}
          <ExportCsv onExported={onExported} />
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

      {isAndroid && passkeys && (
        <section className="settings-section">
          <h3>Passkeys</h3>
          <p>
            DLOCK can save and use passkeys for websites in Chrome, Brave and other supported browsers (not in
            apps). Each time, Android asks for your fingerprint or screen lock. Passkeys sync with your other devices
            and work in KeePassXC.
          </p>
          <div className="form-buttons">
            <button type="button" className="secondary-button" onClick={() => void openPasskeySettings()}>
              Turn on DLOCK for passkeys
            </button>
          </div>
          <p className="hint">In Android's "Passwords, passkeys & accounts", turn DLOCK on.</p>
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

/** "last synced 29/11/2026" or "never synced". */
function lastSyncLabel(device: Device): string {
  return device.lastSync === null ? "never synced" : `last synced ${new Date(device.lastSync * 1000).toLocaleString()}`;
}
