import { FormEvent, useEffect, useRef, useState } from "react";
import { applyJoin, cancelJoin, joinCounts, JoinPreview, JoinRow, prepareJoin, summaryText, syncNow } from "./sync";

const STATUS_LABELS: Record<JoinRow["status"], string> = {
  new: "Added",
  duplicate: "Already there, skipped",
  similar: "Added, looks like one already there",
};

interface FirstSyncProps {
  /** Done: what to tell the user. */
  onDone: (message: string) => void;
  onCancel: () => void;
}

/**
 * Phone (Android), first sync with the laptop: this phone's vault and the laptop's were made
 * separately, so this phone's entries are added to the laptop's vault, which this phone uses from
 * then on. Shows what will happen before anything changes.
 */
export function FirstSync({ onDone, onCancel }: FirstSyncProps) {
  const [preview, setPreview] = useState<JoinPreview | null>(null);
  const [askPassword, setAskPassword] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState<string | null>(null);
  // Fetch the laptop's vault once (StrictMode runs effects twice).
  const started = useRef(false);

  async function load(laptopPassword: string | null) {
    setBusy(true);
    setError(null);
    try {
      const start = await prepareJoin(laptopPassword);
      if (start.kind === "preview") {
        setPreview(start.preview);
        setAskPassword(false);
      } else {
        setAskPassword(true);
        if (start.wrong) setError("That password doesn't open the laptop's vault.");
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setPassword("");
      setBusy(false);
    }
  }

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    void load(null);
  }, []);

  function handlePassword(event: FormEvent) {
    event.preventDefault();
    void load(password);
  }

  async function combine() {
    setBusy(true);
    setError(null);
    try {
      await applyJoin();
      const outcome = await syncNow();
      onDone(
        outcome.kind === "synced"
          ? `Vaults combined and synced (${summaryText(outcome.summary)}). Your old vault was kept as vault.before-sync.kdbx. Use the laptop's master password from now on, and turn fingerprint unlock on again in Settings.`
          : "Vaults combined, but the laptop still asks to combine; tap Sync now again.",
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function cancel() {
    await cancelJoin().catch(() => {});
    onCancel();
  }

  const counts = preview ? joinCounts(preview) : null;
  return (
    <div className="pairing-panel">
      <h4>First sync</h4>
      <p>
        This phone's vault and the laptop's were made separately. DLOCK adds this phone's entries to the laptop's vault,
        and this phone uses that vault (with the laptop's master password) from then on. Nothing on the laptop is changed
        or removed.
      </p>
      {askPassword && (
        <form className="pairing-panel" onSubmit={handlePassword}>
          <label className="field">
            The laptop's master password
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete="off"
              spellCheck={false}
              disabled={busy}
            />
          </label>
          <div className="form-buttons">
            <button type="submit" className="primary-button" disabled={busy || password === ""}>
              Continue
            </button>
            <button type="button" className="secondary-button" onClick={() => void cancel()} disabled={busy}>
              Cancel
            </button>
          </div>
        </form>
      )}
      {preview && counts && (
        <>
          <p>
            {counts.new + counts.similar} of this phone's entries will be added
            {counts.duplicate > 0 && `, ${counts.duplicate} are already on the laptop and skipped`}
            {counts.similar > 0 && `; ${counts.similar} look like entries already there, so check them later`}.
          </p>
          <ul className="join-preview">
            {preview.rows.map((row) => (
              <li key={row.id}>
                <span>
                  {row.title || "(no title)"}
                  {row.username && <span className="hint"> · {row.username}</span>}
                  {row.group && <span className="hint"> · {row.group}</span>}
                  {row.hasOtp && <span className="hint"> · 2FA</span>}
                </span>
                <span className={row.status === "similar" ? "code-error" : "hint"}>{STATUS_LABELS[row.status]}</span>
              </li>
            ))}
          </ul>
          <div className="form-buttons">
            <button type="button" className="primary-button" onClick={() => void combine()} disabled={busy}>
              {busy ? "Working…" : "Combine vaults"}
            </button>
            <button type="button" className="secondary-button" onClick={() => void cancel()} disabled={busy}>
              Cancel
            </button>
          </div>
        </>
      )}
      {busy && !preview && !askPassword && <p>Getting the laptop's vault…</p>}
      {error && <p className="code-error">{error}</p>}
      {error && !preview && !askPassword && (
        <div className="form-buttons">
          <button type="button" className="secondary-button" onClick={() => void cancel()}>
            Cancel
          </button>
        </div>
      )}
    </div>
  );
}
