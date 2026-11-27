import { FormEvent, useEffect, useState } from "react";
import "./App.css";
import { checkNewPassword } from "./passwordCheck";
import { createVault, getVaultStatus, lockVault, unlockVault, VaultStatus } from "./vault";

function App() {
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    getVaultStatus().then(setStatus, (err) => setError(String(err)));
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

  if (status === null) {
    return (
      <main className="container">
        <h1>DLOCK</h1>
        <p className={error ? "error" : undefined}>{error ?? "Loading…"}</p>
      </main>
    );
  }

  return (
    <main className="container">
      <h1>DLOCK</h1>

      {status.unlocked ? (
        <div className="vault-form">
          <p>Vault unlocked.</p>
          <button type="button" onClick={() => void run(lockVault)} disabled={busy}>
            {busy ? "Working…" : "Lock"}
          </button>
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
