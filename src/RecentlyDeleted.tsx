import { useEffect, useState } from "react";
import { deletedText, displayTitle, sortDeleted } from "./entries";
import { DeletedRow, emptyRecentlyDeleted, listDeleted, purgeEntry, restoreEntry } from "./vault";

/** What is waiting for confirmation: deleting one entry for good, or all of them. */
type Confirming = { kind: "one"; row: DeletedRow } | { kind: "all" } | null;

interface RecentlyDeletedProps {
  /** An entry went back to the live list. */
  onRestored: () => void;
}

/** Recently Deleted (the Recycle Bin): restore entries or delete them for good. */
export function RecentlyDeleted({ onRestored }: RecentlyDeletedProps) {
  const [rows, setRows] = useState<DeletedRow[] | null>(null);
  const [confirming, setConfirming] = useState<Confirming>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function reload() {
    setRows(sortDeleted(await listDeleted()));
  }

  useEffect(() => {
    reload().catch((err) => setError(String(err)));
  }, []);

  /** Runs a change, then shows the list again as Rust now has it. */
  async function change(work: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await work();
      setConfirming(null);
      await reload();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  if (rows === null) {
    return error ? (
      <p className="error" role="alert">
        {error}
      </p>
    ) : (
      <p>Loading…</p>
    );
  }

  const now = Date.now();
  return (
    <>
      <p className="hint">
        Deleted entries stay here until you delete them for good. Deleting for good also removes them from
        your other devices at the next sync.
      </p>
      {rows.length === 0 ? (
        <p className="empty">Nothing in Recently Deleted.</p>
      ) : (
        <ul className="entry-list">
          {rows.map((row) => (
            <li key={row.id} className="deleted-row">
              <div className="entry-row">
                <span className="entry-title">{displayTitle(row)}</span>
                <span className="entry-subtitle">
                  {[row.username, deletedText(row.deleted, now)].filter(Boolean).join(" · ")}
                </span>
              </div>
              <div className="deleted-actions">
                <button
                  type="button"
                  className="link-button"
                  onClick={() => void change(() => restoreEntry(row.id).then(onRestored))}
                  disabled={busy}
                >
                  Restore
                </button>
                <button
                  type="button"
                  className="link-button danger-link"
                  onClick={() => setConfirming({ kind: "one", row })}
                  disabled={busy}
                >
                  Delete now
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}

      {confirming ? (
        <div className="confirm-box" role="alertdialog" aria-label="Delete for good">
          <p>
            {confirming.kind === "one"
              ? `Delete "${displayTitle(confirming.row)}" for good? This can't be undone.`
              : `Delete all ${rows.length} entries in Recently Deleted for good? This can't be undone.`}
          </p>
          <div className="form-buttons">
            <button type="button" className="secondary-button" onClick={() => setConfirming(null)} disabled={busy}>
              Cancel
            </button>
            <button
              type="button"
              className="danger-button"
              onClick={() =>
                void change(() =>
                  confirming.kind === "one" ? purgeEntry(confirming.row.id) : emptyRecentlyDeleted(),
                )
              }
              disabled={busy}
            >
              {busy ? "Deleting…" : "Delete for good"}
            </button>
          </div>
        </div>
      ) : (
        rows.length > 0 && (
          <div className="form-buttons">
            <button
              type="button"
              className="danger-button"
              onClick={() => setConfirming({ kind: "all" })}
              disabled={busy}
            >
              Delete all
            </button>
          </div>
        )
      )}

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </>
  );
}
