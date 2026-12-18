import { CSSProperties, FormEvent, useEffect, useRef, useState } from "react";
import "./App.css";
import { ACTIVITY_REPORT_INTERVAL_MS, throttle } from "./activity";
import { cancelAutoType, onAutoTypeRequest, pendingAutoType } from "./autoType";
import { AutoTypePicker } from "./AutoTypePicker";
import { BrowserApproval } from "./BrowserApproval";
import { Section, SECTION_LABELS, SortOrder } from "./entries";
import { EntryDetails } from "./EntryDetails";
import { EntryForm } from "./EntryForm";
import { EntryList } from "./EntryList";
import { Icon, IconName } from "./Icon";
import { Logo } from "./Logo";
import { ImportScreen } from "./ImportScreen";
import { ReceiveShare } from "./ReceiveShare";
import { LeftoverCsvWarning } from "./LeftoverCsvWarning";
import { NewDeviceSetup } from "./NewDeviceSetup";
import { checkNewPassword } from "./passwordCheck";
import { isAndroid } from "./platform";
import { afterMasterUnlock, QUICK_UNLOCK_NAME, quickUnlock, quickUnlockStatus } from "./quickUnlock";
import { SettingsScreen } from "./SettingsScreen";
import { ShareScreen } from "./ShareScreen";
import { onVaultSynced, summaryText } from "./sync";
import { useMediaQuery, WIDE_QUERY } from "./useMediaQuery";
import { useNotice } from "./useNotice";
import { withViewTransition } from "./viewTransition";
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
  | { kind: "form"; id: string | null; wifi?: boolean }
  | { kind: "import" }
  | { kind: "share"; ids: string[] }
  | { kind: "receive" }
  | { kind: "settings" };

const LIST: View = { kind: "list" };

const SECTIONS = Object.keys(SECTION_LABELS) as Section[];

const SECTION_ICONS: Record<Section, IconName> = {
  all: "grid",
  passwords: "key",
  codes: "timer",
  wifi: "wifi",
  security: "shield",
  deleted: "trash",
};

function App() {
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [view, setView] = useState<View>(LIST);
  // No vault yet: get it from a paired device instead of creating one.
  const [receiving, setReceiving] = useState(false);
  // Counting up reloads the entry list (its key): after a phone synced (laptop) and after an entry
  // is saved or deleted (the two-pane layout keeps the list on screen).
  const [listVersion, setListVersion] = useState(0);
  const [syncNotice, setSyncNotice] = useNotice();
  // Kept here, not in the list, so they survive opening an entry and going back.
  const [section, setSection] = useState<Section>("all");
  const [query, setQuery] = useState("");
  const [sortOrder, setSortOrder] = useState<SortOrder>("title");
  const [leftoverCsv, setLeftoverCsv] = useState<LeftoverCsv | null>(null);
  // Windows: title of the window waiting for auto-type (kept while locked, shown after unlocking).
  const [autoTypeTitle, setAutoTypeTitle] = useState<string | null>(null);
  // Fingerprint (Android) / Windows Hello unlock can be used now (shows the unlock-screen button).
  const [fingerprintReady, setFingerprintReady] = useState(false);
  // The fingerprint prompt opens by itself at most once while the vault stays locked, so
  // cancelling it doesn't bring it back (also stops StrictMode's double effects prompting twice).
  const fingerprintOffered = useRef(false);
  // Whether the screen shows the unlocked vault; refreshStatus animates only when this flips.
  const shownUnlocked = useRef(false);
  const wide = useMediaQuery(WIDE_QUERY);

  /** Checks whether an imported CSV is still on disk (on launch and after importing/deleting). */
  function checkLeftoverCsv() {
    importLeftover().then(setLeftoverCsv, (err) => setError(String(err)));
  }

  /**
   * Re-reads the vault status and, while locked, whether quick unlock (fingerprint / Windows Hello)
   * is ready. With `offerFingerprint`, opens its prompt if it hasn't been offered yet.
   */
  async function refreshStatus(offerFingerprint = false) {
    try {
      const next = await getVaultStatus();
      if (next.unlocked !== shownUnlocked.current) {
        shownUnlocked.current = next.unlocked;
        withViewTransition(() => setStatus(next));
      } else {
        setStatus(next);
      }
      if (!next.exists || next.unlocked) return;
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
    const stopAutoType = isAndroid ? null : onAutoTypeRequest(setAutoTypeTitle);
    if (!isAndroid) pendingAutoType().then(setAutoTypeTitle, (err) => setError(String(err)));

    const stopSynced = isAndroid
      ? null
      : onVaultSynced((notice) => {
          setListVersion((count) => count + 1);
          setSyncNotice(`Synced with ${notice.device}: ${summaryText(notice.summary)}.`);
        });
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
      void stopAutoType?.then((stop) => stop());
      void stopSynced?.then((stop) => stop());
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
      // Restarts quick unlock's N days, or asks for a fingerprint / Windows Hello once to turn it
      // on again. The vault is already unlocked, so a problem here is only reported.
      await afterMasterUnlock().catch((err) => setError(String(err)));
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
        <h1 className="brand">
          <Logo />
          DLOCK
        </h1>
        <p className={error ? "error" : undefined}>{error ?? "Loading…"}</p>
      </main>
    );
  }

  if (status.unlocked && autoTypeTitle === null) {
    // Sections and screens can be opened from the list or an entry, never from inside a form or
    // flow (an edit, import, share, settings), so those can't be left by accident.
    const navDisabled = busy || !(view.kind === "list" || view.kind === "details");
    // Wide screens show the list beside an entry (or its form); other screens stay full width.
    const split = wide && (view.kind === "list" || view.kind === "details" || view.kind === "form");
    const listShown = view.kind === "list" || (split && view.kind === "details");
    const reloadList = () => setListVersion((count) => count + 1);

    const entryList = (
      <EntryList
        key={listVersion}
        section={section}
        query={query}
        onQueryChange={setQuery}
        sortOrder={sortOrder}
        onSortOrderChange={setSortOrder}
        selectedId={view.kind === "details" || view.kind === "form" ? view.id : null}
        onSelect={(id) => setView({ kind: "details", id })}
      />
    );
    const entryPane =
      view.kind === "details" ? (
        <EntryDetails
          key={view.id}
          id={view.id}
          onBack={split ? undefined : () => setView(LIST)}
          onEdit={() => setView({ kind: "form", id: view.id })}
          onDeleted={() => {
            setView(LIST);
            reloadList();
          }}
          onShare={() => setView({ kind: "share", ids: [view.id] })}
        />
      ) : view.kind === "form" ? (
        <EntryForm
          key={view.id ?? "new"}
          id={view.id}
          wifi={view.wifi}
          onSaved={(id) => {
            setView({ kind: "details", id });
            reloadList();
          }}
          onCancel={() => setView(view.id === null ? LIST : { kind: "details", id: view.id })}
        />
      ) : null;
    return (
      <div className="app-shell">
        <aside className="sidebar">
          <h1 className="brand">
            <Logo />
            DLOCK
          </h1>
          <nav className="section-nav" aria-label="Sections">
            {/* The highlight behind the selected section; slides between rows (App.css). */}
            <span
              className="nav-indicator"
              aria-hidden="true"
              style={{ "--index": SECTIONS.indexOf(section) } as CSSProperties}
            />
            {SECTIONS.map((key) => (
              <button
                key={key}
                type="button"
                className={section === key ? "nav-item selected" : "nav-item"}
                aria-current={section === key ? "page" : undefined}
                onClick={() => {
                  setSection(key);
                  setView(LIST);
                }}
                disabled={navDisabled}
              >
                <Icon name={SECTION_ICONS[key]} />
                <span className="nav-label">{SECTION_LABELS[key]}</span>
              </button>
            ))}
          </nav>
          <div className="sidebar-actions">
            {/* Import reads a file by path, which Android's file picker doesn't give (see import.rs). */}
            {!isAndroid && (
              <button
                type="button"
                className="nav-item"
                onClick={() => setView({ kind: "import" })}
                disabled={navDisabled}
              >
                <Icon name="import" />
                <span className="nav-label">Import…</span>
              </button>
            )}
            <button
              type="button"
              className="nav-item"
              onClick={() => setView({ kind: "share", ids: [] })}
              disabled={navDisabled}
            >
              <Icon name="share" />
              <span className="nav-label">Share…</span>
            </button>
            <button
              type="button"
              className="nav-item"
              onClick={() => setView({ kind: "settings" })}
              disabled={navDisabled}
            >
              <Icon name="settings" />
              <span className="nav-label">Settings</span>
            </button>
          </div>
        </aside>

        <main className={split ? "main wide" : "main"}>
          <header className="main-header">
            {(view.kind === "list" || split) && <h2 className="screen-title">{SECTION_LABELS[section]}</h2>}
            <div className="header-actions">
              {listShown && (
                <button
                  type="button"
                  className="primary-button"
                  onClick={() => setView({ kind: "form", id: null, wifi: section === "wifi" })}
                  disabled={busy}
                >
                  <Icon name="plus" />
                  New
                </button>
              )}
              <button type="button" className="secondary-button" onClick={handleLock} disabled={busy}>
                <Icon name="lock" />
                {busy ? "Working…" : "Lock"}
              </button>
            </div>
          </header>
          {leftoverCsv && <LeftoverCsvWarning leftover={leftoverCsv} onDeleted={checkLeftoverCsv} />}
          {!isAndroid && <BrowserApproval />}
          {syncNotice && <p className="hint">{syncNotice}</p>}
          {/* One tree for both layouts (only the class changes), so resizing the window across the
              two-pane width doesn't remount an open form and lose its edits. */}
          <div className={split ? "panes split" : "panes"}>
            {(split || view.kind === "list") && (
              // Inert while a form is open, so a row click can't drop unsaved edits.
              <section className="list-pane" aria-label="Entries" inert={view.kind === "form"}>
                {entryList}
              </section>
            )}
            {(split || entryPane) && (
              <section className="detail-pane">
                {entryPane ?? (
                  <p className="pane-empty">
                    <Icon name="key" />
                    Select an entry to see it here.
                  </p>
                )}
              </section>
            )}
          </div>
          {view.kind === "settings" && <SettingsScreen onClose={() => setView(LIST)} onExported={checkLeftoverCsv} />}
          {view.kind === "share" && (
            <ShareScreen
              initialIds={view.ids}
              onReceive={() => setView({ kind: "receive" })}
              onClose={() => setView(LIST)}
            />
          )}
          {view.kind === "receive" && <ReceiveShare onClose={() => setView(LIST)} />}
          {view.kind === "import" && (
            <ImportScreen
              onClose={() => setView(LIST)}
              onOpenEntry={(id) => setView({ kind: "details", id })}
              onImported={checkLeftoverCsv}
            />
          )}
          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
          <p className="vault-path">{status.path}</p>
        </main>
      </div>
    );
  }

  return (
    <main className={status.unlocked ? "container unlocked" : "container"} aria-busy={busy}>
      <h1 className="brand">
        <Logo />
        DLOCK
      </h1>
      {leftoverCsv && <LeftoverCsvWarning leftover={leftoverCsv} onDeleted={checkLeftoverCsv} />}

      {status.unlocked && !isAndroid && <BrowserApproval />}

      {status.unlocked && autoTypeTitle !== null ? (
        <AutoTypePicker
          windowTitle={autoTypeTitle}
          onDone={() => setAutoTypeTitle(null)}
          onCancel={() => {
            setAutoTypeTitle(null);
            void cancelAutoType().catch((err) => setError(String(err)));
          }}
        />
      ) : !status.exists && receiving ? (
        <NewDeviceSetup
          onDone={() => {
            setReceiving(false);
            void refreshStatus();
          }}
          onCancel={() => setReceiving(false)}
        />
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
          {!status.exists && (
            <button type="button" className="secondary-button" onClick={() => setReceiving(true)} disabled={busy}>
              {isAndroid ? "Get my vault from the laptop" : "Receive my vault from a phone"}
            </button>
          )}
          {status.exists && fingerprintReady && (
            <button type="button" className="secondary-button" onClick={handleFingerprint} disabled={busy}>
              Unlock with {QUICK_UNLOCK_NAME}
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
