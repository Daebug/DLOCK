import { useState } from "react";
import { deleteImportFile, LeftoverCsv } from "./vault";

interface LeftoverCsvWarningProps {
  leftover: LeftoverCsv;
  /** Called after the file is deleted, so the app checks again. */
  onDeleted: () => void;
}

/** Shown on every launch while an imported CSV (passwords in plain text) is still on the PC. */
export function LeftoverCsvWarning({ leftover, onDeleted }: LeftoverCsvWarningProps) {
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleDelete() {
    setDeleting(true);
    setError(null);
    try {
      await deleteImportFile();
      onDeleted();
    } catch (err) {
      setError(String(err));
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div className="leftover-warning" role="alert">
      <p>
        <strong>Your exported passwords file is still on this PC.</strong> It holds your passwords unencrypted:
      </p>
      <p className="leftover-path">{leftover.path}</p>
      <p className="hint">
        DLOCK overwrites it before deleting, but SSDs can keep old copies, so also don't leave other copies
        around (e.g. in Downloads or the Recycle Bin).
        {leftover.inOneDrive &&
          " It's in a OneDrive folder: after deleting, also empty the Recycle Bin on the OneDrive website, since OneDrive may have uploaded it."}
      </p>
      <button type="button" className="danger-button" onClick={() => void handleDelete()} disabled={deleting}>
        {deleting ? "Deleting…" : "Delete the CSV file now"}
      </button>
      {error && <p className="code-error">{error}</p>}
    </div>
  );
}
