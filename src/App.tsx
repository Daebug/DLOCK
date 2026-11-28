import { FormEvent, useEffect, useState } from "react";
import "./App.css";
import { Section, SortOrder } from "./entries";
import { EntryDetails } from "./EntryDetails";
import { EntryForm } from "./EntryForm";
import { EntryList } from "./EntryList";
import { ImportScreen } from "./ImportScreen";
import { LeftoverCsvWarning } from "./LeftoverCsvWarning";
import { checkNewPassword } from "./passwordCheck";
import { isAndroid } from "./platform";
import {
  createVault,
  getVaultStatus,
  importLeftover,
  LeftoverCsv,
  lockVault,
  unlockVault,
  VaultStatus,
} from "./vault";

/** Which screen of the unlocked vault is shown. A form with `id: null` adds a new entry. */
type View =
  | { kind: "list" }
  | { kind: "details"; id: string }
  | { kind: "form"; id: string | null }
  | { kind: "import" };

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

  /** Checks whether an imported CSV is still on disk (on launch and after importing/deleting). */
  function checkLeftoverCsv() {
    importLeftover().then(setLeftoverCsv, (err) => setError(String(err)));
  }

  useEffect(() => {
    getVaultStatus().then(setStatus, (err) => setError(String(err)));
    checkLeftoverCsv();
  }, []);

  /** Runs a vault command, then refreshes the status. Typed passwords are always cleared. */
  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await action();
      setStatus(await getVaultStatus());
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
    void run(() => unlockVault(password));
  }

  /** Closing the open entry or form first also drops any revealed password. */
  function handleLock() {
    setView(LIST);
    setSection("all");
    setQuery("");
    setSortOrder("title");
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
