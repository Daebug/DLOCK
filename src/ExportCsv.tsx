import { FormEvent, useState } from "react";
import { EXPORT_CONFIRM_WORD, exportCsv } from "./backup";

interface ExportCsvProps {
  /** A CSV was written (DLOCK now warns about it until it's deleted). */
  onExported: () => void;
}

/**
 * Windows: export every password as an unencrypted CSV (Apple's columns), only after a warning,
 * the master password and typing the confirmation word.
 */
export function ExportCsv({ onExported }: ExportCsvProps) {
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState("");
  const [confirmWord, setConfirmWord] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  function close() {
    setOpen(false);
    setPassword("");
    setConfirmWord("");
    setError(null);
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const exported = await exportCsv(password);
      // The master password isn't kept in the UI longer than needed.
      setPassword("");
      if (exported) {
        close();
        setNotice(
          `Exported ${exported.entries} entries to ${exported.path}. Delete the file as soon as you're done with it.`,
        );
        onExported();
      }
    } catch (err) {
      setPassword("");
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  if (!open) {
    return (
      <>
        <div className="form-buttons">
          <button type="button" className="secondary-button" onClick={() => setOpen(true)}>
            Export unencrypted CSV…
          </button>
        </div>
        {notice && <p>{notice}</p>}
      </>
    );
  }

  return (
    <form className="confirm-box" onSubmit={handleSubmit}>
      <p>
        <strong>Warning: the CSV file holds all your passwords, 2FA keys and notes unencrypted.</strong> Anyone or any
        program that can read the file can read them. Only export to move to another password manager, keep the file
        out of cloud-synced folders, and delete it right after. DLOCK warns you on every launch until it's deleted.
      </p>
      <p className="hint">
        Columns: Title, URL, Username, Password, Notes, OTPAuth. Tags, extra fields, attachments, history and Recently
        Deleted are not included. For a backup, use "Back up to a drive…" instead (encrypted).
      </p>
      <label className="field">
        Master password
        <input
          type="password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          autoComplete="off"
          disabled={busy}
        />
      </label>
      <label className="field">
        Type {EXPORT_CONFIRM_WORD} to confirm
        <input
          type="text"
          value={confirmWord}
          onChange={(event) => setConfirmWord(event.target.value)}
          autoComplete="off"
          spellCheck={false}
          disabled={busy}
        />
      </label>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <div className="form-buttons">
        <button type="button" className="secondary-button" onClick={close} disabled={busy}>
          Cancel
        </button>
        <button
          type="submit"
          className="danger-button"
          disabled={busy || password === "" || confirmWord.trim() !== EXPORT_CONFIRM_WORD}
        >
          {busy ? "Exporting…" : "Export…"}
        </button>
      </div>
    </form>
  );
}
