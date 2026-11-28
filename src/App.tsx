import { FormEvent, useEffect, useRef, useState } from "react";
import "./App.css";
import { ACTIVITY_REPORT_INTERVAL_MS, throttle } from "./activity";
import { afterMasterUnlock, quickUnlock, quickUnlockStatus } from "./androidPlugin";
import { Section, SortOrder } from "./entries";
import { EntryDetails } from "./EntryDetails";
import { EntryForm } from "./EntryForm";
import { EntryList } from "./EntryList";
import { ImportScreen } from "./ImportScreen";
import { LeftoverCsvWarning } from "./LeftoverCsvWarning";
import { checkNewPassword } from "./passwordCheck";
import { isAndroid } from "./platform";
import { SettingsScreen } from "./SettingsScreen";
import {
  createVault,
  getVaultStatus,
  importLeftover,
  LeftoverCsv,
  lockVault,
  noteActivity,
  onVaultLocked,
  unlockVault,
  VaultStatus,
} from "./vault";

/** Which screen of the unlocked vault is shown. A form with `id: null` adds a new entry. */
type View =
  | { kind: "list" }
  | { kind: "details"; id: string }
  | { kind: "form"; id: string | null }
  | { kind: "import" }
  | { kind: "settings" };

const LIST: View = { kind: "list" };

function App() {
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [view, setView] = useState<View>(LIST);
  // Kept here, not in the list, so they survive opening an entry and going back.
  const [section, setSection] = useState<Section>("all");
  const [query, setQuery] = useState("");
  const [sortOrder, setSortOrder] = useState<SortOrder>("title");
  const [leftoverCsv, setLeftoverCsv] = useState<LeftoverCsv | null>(null);
  // Android: fingerprint unlock can be used now (shows the button on the unlock screen).
  const [fingerprintReady, setFingerprintReady] = useState(false);
  // The fingerprint prompt opens by itself at most once while the vault stays locked, so
  // cancelling it doesn't bring it back (also stops StrictMode's double effects prompting twice).
  const fingerprintOffered = useRef(false);

  /** Checks whether an imported CSV is still on disk (on launch and after importing/deleting). */
  function checkLeftoverCsv() {
    importLeftover().then(setLeftoverCsv, (err) => setError(String(err)));
  }

  /**
   * Re-reads the vault status and, on Android while locked, whether fingerprint unlock is ready.
   * With `offerFingerprint`, opens the fingerprint prompt if it hasn't been offered yet.
   */
  async function refreshStatus(offerFingerprint = false) {
    try {
      const next = await getVaultStatus();
      setStatus(next);
      if (!isAndroid || !next.exists || next.unlocked) return;
      const ready = (await quickUnlockStatus()).state === "ready";
      setFingerprintReady(ready);
      if (ready && offerFingerprint && !fingerprintOffered.current && document.visibilityState === "visible") {
        fingerprintOffered.current = true;
        handleFingerprint();
      }
    } catch (err) {
      setError(String(err));
    }
  }

  /** Back to the entry list with search and sort reset; also drops any revealed password. */
  function resetView() {
    setView(LIST);
    setSection("all");
    setQuery("");
    setSortOrder("title");
  }

  useEffect(() => {
    void refreshStatus(true);
    checkLeftoverCsv();

    // Locked by auto-lock or Android (screen off): show the unlock screen.
    const unlisten = onVaultLocked(() => {
      resetView();
      void refreshStatus();
    });
    // Coming back to DLOCK: the vault may have been locked (or unlocked by autofill) meanwhile.
    function handleVisibility() {
      if (document.visibilityState === "visible") void refreshStatus(true);
    }
    document.addEventListener("visibilitychange", handleVisibility);
    return () => {
      void unlisten.then((stop) => stop());
      document.removeEventListener("visibilitychange", handleVisibility);
    };
  }, []);

  // While unlocked, taps and key presses restart the auto-lock's inactivity time.
  const unlocked = status?.unlocked ?? false;
  useEffect(() => {
    if (!unlocked) return;
    fingerprintOffered.current = false;
    // A failed report only means the vault may lock a little earlier.
    const onActivity = throttle(() => void noteActivity().catch(() => {}), ACTIVITY_REPORT_INTERVAL_MS);
    window.addEventListener("pointerdown", onActivity, true);
    window.addEventListener("keydown", onActivity, true);
    return () => {
      window.removeEventListener("pointerdown", onActivity, true);
      window.removeEventListener("keydown", onActivity, true);
    };
  }, [unlocked]);

  /** Runs a vault command, then refreshes the status. Typed passwords are always cleared. */
  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await action();
      await refreshStatus();
    } catch (err) {
      setError(String(err));
    } finally {
      setPassword("");
      setConfirm("");
      setBusy(false);
    }
  }

  function handleCreate(event: FormEvent) {
    event.preventDefault();
    const problem = checkNewPassword(password, confirm);
    if (problem) {
      setError(problem);
      setPassword("");
      setConfirm("");
      return;
    }
    void run(() => createVault(password));
  }

  function handleUnlock(event: FormEvent) {
    event.preventDefault();
    void run(async () => {
      await unlockVault(password);
      // Restarts fingerprint unlock's N days, or asks for a fingerprint after a reboot. The vault
      // is already unlocked, so a problem here is only reported.
      if (isAndroid) await afterMasterUnlock().catch((err) => setError(String(err)));
    });
  }

  function handleFingerprint() {
    void run(async () => {
      await quickUnlock();
    });
  }

  function handleLock() {
    resetView();
    void run(lockVault);
  }

  if (status === null) {
    return (
      <main className="container">
        <h1>DLOCK</h1>
        <p className={error ? "error" : undefined}>{error ?? "Loading…"}</p>
      </main>
    );
  }

  return (
    <main className={status.unlocked ? "container unlocked" : "container"}>
      <h1>DLOCK</h1>
      {leftoverCsv && <LeftoverCsvWarning leftover={leftoverCsv} onDeleted={checkLeftoverCsv} />}

      {status.unlocked ? (
        <div className="vault-view">
          <div className="toolbar">
            {/* Import reads a file by path, which Android's file picker doesn't give (see import.rs). */}
            {view.kind === "list" && !isAndroid && (
              <button
                type="button"
                className="secondary-button"
                onClick={() => setView({ kind: "import" })}
                disabled={busy}
              >
                Import…
              </button>
            )}
            {view.kind === "list" && (
              <button
                type="button"
                className="secondary-button"
                onClick={() => setView({ kind: "settings" })}
                disabled={busy}
              >
                Settings
              </button>
            )}
            {view.kind === "list" && (
              <button
                type="button"
                className="secondary-button"
                onClick={() => setView({ kind: "form", id: null })}
                disabled={busy}
              >
                + New
              </button>
            )}
            <button type="button" className="primary-button" onClick={handleLock} disabled={busy}>
              {busy ? "Working…" : "Lock"}
            </button>
          </div>
          {view.kind === "list" && (
            <EntryList
              section={section}
              onSectionChange={setSection}
              query={query}
              onQueryChange={setQuery}
              sortOrder={sortOrder}
              onSortOrderChange={setSortOrder}
              onSelect={(id) => setView({ kind: "details", id })}
            />
          )}
          {view.kind === "details" && (
            <EntryDetails
              key={view.id}
              id={view.id}
              onBack={() => setView(LIST)}
              onEdit={() => setView({ kind: "form", id: view.id })}
              onDeleted={() => setView(LIST)}
            />
          )}
          {view.kind === "form" && (
            <EntryForm
              key={view.id ?? "new"}
              id={view.id}
              onSaved={(id) => setView({ kind: "details", id })}
              onCancel={() => setView(view.id === null ? LIST : { kind: "details", id: view.id })}
            />
          )}
          {view.kind === "settings" && <SettingsScreen onClose={() => setView(LIST)} />}
          {view.kind === "import" && (
            <ImportScreen
              onClose={() => setView(LIST)}
              onOpenEntry={(id) => setView({ kind: "details", id })}
              onImported={checkLeftoverCsv}
            />
          )}
        </div>
      ) : (
        <form className="vault-form" onSubmit={status.exists ? handleUnlock : handleCreate}>
          <h2>{status.exists ? "Unlock vault" : "Create vault"}</h2>
          <PasswordInput label="Master password" value={password} onChange={setPassword} disabled={busy} />
          {!status.exists && (
            <PasswordInput
              label="Confirm master password"
              value={confirm}
              onChange={setConfirm}
              disabled={busy}
            />
          )}
          <button type="submit" disabled={busy}>
            {busy ? "Working…" : status.exists ? "Unlock" : "Create vault"}
          </button>
          {status.exists && fingerprintReady && (
            <button type="button" className="secondary-button" onClick={handleFingerprint} disabled={busy}>
              Unlock with fingerprint
            </button>
          )}
        </form>
      )}

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <p className="vault-path">{status.path}</p>
    </main>
  );
}

interface PasswordInputProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  disabled: boolean;
}

function PasswordInput({ label, value, onChange, disabled }: PasswordInputProps) {
  return (
    <label className="field">
      {label}
      <input
        type="password"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        autoComplete="off"
        spellCheck={false}
        disabled={disabled}
      />
    </label>
  );
}

export default App;
