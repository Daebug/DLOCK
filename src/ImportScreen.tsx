import { useEffect, useState } from "react";
import { displayTitle } from "./entries";
import { FIELD_LABELS, importCounts, importSummary, mappingOf, plural, rowNotes, withField } from "./importPreview";
import { MigrationChecklist } from "./MigrationChecklist";
import {
  cancelImport,
  chooseImportFile,
  ImportField,
  ImportPreview,
  ImportResult,
  previewImport,
  runImport,
} from "./vault";

type Stage =
  | { kind: "start" }
  | { kind: "preview"; fileName: string; preview: ImportPreview }
  | { kind: "done"; result: ImportResult }
  | { kind: "checklist" };

interface ImportScreenProps {
  onClose: () => void;
  onOpenEntry: (id: string) => void;
  /** Called after a successful import, so the app shows the offer to delete the CSV. */
  onImported: () => void;
}

/**
 * Imports an Apple Passwords CSV: instructions → choose the file (read in Rust) → column mapping
 * and row preview → import → result. The CSV's passwords, notes and 2FA secrets never reach
 * this screen.
 */
export function ImportScreen({ onClose, onOpenEntry, onImported }: ImportScreenProps) {
  const [stage, setStage] = useState<Stage>({ kind: "start" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Leaving the screen forgets a chosen CSV in Rust (locking does too).
  useEffect(() => () => void cancelImport(), []);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  const chooseFile = () =>
    run(async () => {
      const chosen = await chooseImportFile();
      if (chosen) setStage({ kind: "preview", ...chosen });
    });

  function changeField(index: number, field: ImportField) {
    if (stage.kind !== "preview") return;
    const mapping = withField(mappingOf(stage.preview), index, field);
    void run(async () => setStage({ ...stage, preview: await previewImport(mapping) }));
  }

  function startImport() {
    if (stage.kind !== "preview") return;
    const mapping = mappingOf(stage.preview);
    void run(async () => {
      setStage({ kind: "done", result: await runImport(mapping) });
      onImported();
    });
  }

  return (
    <div className="entry-details import-screen">
      <button type="button" className="link-button" onClick={onClose} disabled={busy}>
        ‹ All entries
      </button>
      <h2>Import from Apple Passwords</h2>

      {stage.kind === "start" && (
        <>
          <ol className="import-steps">
            <li>On this PC, open the iCloud Passwords app and sign in.</li>
            <li>Click the select button, then Select All (or pick at least two accounts).</li>
            <li>Click Export Passwords, then Export Passwords again, and save the CSV file.</li>
            <li>Choose that file below. Nothing is written until you confirm.</li>
          </ol>
          <p className="hint">
            The CSV holds your passwords unencrypted. DLOCK offers to delete it after the import.
          </p>
          <div className="form-buttons">
            <button type="button" className="primary-button" onClick={() => void chooseFile()} disabled={busy}>
              {busy ? "Reading…" : "Choose CSV file…"}
            </button>
          </div>
          <button
            type="button"
            className="link-button"
            onClick={() => setStage({ kind: "checklist" })}
            disabled={busy}
          >
            Already imported? Open the migration checklist
          </button>
        </>
      )}

      {stage.kind === "preview" && (
        <PreviewStage
          fileName={stage.fileName}
          preview={stage.preview}
          busy={busy}
          onFieldChange={changeField}
          onChooseAnother={() => void chooseFile()}
          onImport={startImport}
          onCancel={onClose}
        />
      )}

      {stage.kind === "done" && <ResultStage result={stage.result} onDone={onClose} onOpenEntry={onOpenEntry} />}

      {stage.kind === "checklist" && <MigrationChecklist result={null} onOpenEntry={onOpenEntry} />}

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

interface PreviewStageProps {
  fileName: string;
  preview: ImportPreview;
  busy: boolean;
  onFieldChange: (index: number, field: ImportField) => void;
  onChooseAnother: () => void;
  onImport: () => void;
  onCancel: () => void;
}

function PreviewStage({ fileName, preview, busy, onFieldChange, onChooseAnother, onImport, onCancel }: PreviewStageProps) {
  const counts = importCounts(preview.rows);
  const canImport = preview.problem === null && counts.toImport > 0;

  return (
    <>
      <p className="import-file">
        File: <strong>{fileName}</strong>
      </p>

      <h3>Columns</h3>
      <p className="hint">Check where each column goes. Unrecognised columns aren't imported unless you choose a field.</p>
      <ul className="entry-list import-columns">
        {preview.columns.map((column, index) => (
          <li key={index} className={column.recognized ? undefined : "unrecognized"}>
            <label className="import-column">
              <span>
                {column.header || `(column ${index + 1}, no name)`}
                {!column.recognized && <span className="hint"> · not recognised</span>}
              </span>
              <select
                value={column.field}
                onChange={(event) => onFieldChange(index, event.target.value as ImportField)}
                disabled={busy}
              >
                {(Object.keys(FIELD_LABELS) as ImportField[]).map((field) => (
                  <option key={field} value={field}>
                    {FIELD_LABELS[field]}
                  </option>
                ))}
              </select>
            </label>
          </li>
        ))}
      </ul>

      {preview.problem ? (
        <p className="error" role="alert">
          {preview.problem}
        </p>
      ) : (
        <>
          <h3>Entries</h3>
          <p>{importSummary(counts)}</p>
          {counts.similar > 0 && (
            <p className="hint">
              {plural(counts.similar, "entry looks", "entries look")} like one already in DLOCK or in the file but
              with a different password or 2FA. They're imported anyway so nothing is lost; tidy them up afterwards.
            </p>
          )}
          <ul className="entry-list">
            {preview.rows.map((row) => (
              <li key={row.line} className={row.status === "duplicate" || row.status === "empty" ? "skipped" : undefined}>
                <div className="entry-row import-row">
                  <span className="entry-title">{displayTitle(row)}</span>
                  {(row.username || row.url) && (
                    <span className="entry-subtitle">{[row.username, row.url].filter(Boolean).join(" · ")}</span>
                  )}
                  {rowNotes(row).map((note) => (
                    <span key={note.text} className={`import-note ${note.kind}`}>
                      {note.text}
                    </span>
                  ))}
                </div>
              </li>
            ))}
          </ul>
        </>
      )}

      <div className="form-buttons">
        <button type="button" className="secondary-button" onClick={onCancel} disabled={busy}>
          Cancel
        </button>
        <button type="button" className="secondary-button" onClick={onChooseAnother} disabled={busy}>
          Choose another file…
        </button>
        <button type="button" className="primary-button" onClick={onImport} disabled={busy || !canImport}>
          {busy ? "Working…" : `Import ${plural(counts.toImport, "entry", "entries")}`}
        </button>
      </div>
    </>
  );
}

interface ResultStageProps {
  result: ImportResult;
  onDone: () => void;
  onOpenEntry: (id: string) => void;
}

function ResultStage({ result, onDone, onOpenEntry }: ResultStageProps) {
  const skipped = result.duplicates + result.empty;
  return (
    <>
      <p className="notice" role="status">
        Imported {plural(result.imported, "entry", "entries")} ({result.withOtp} with 2FA)
        {skipped > 0 && `; skipped ${skipped}`}.
      </p>
      <p className="hint">Delete the CSV file with the button at the top of the screen.</p>
      <MigrationChecklist result={result} onOpenEntry={onOpenEntry} />
      <div className="form-buttons">
        <button type="button" className="primary-button" onClick={onDone}>
          Done
        </button>
      </div>
    </>
  );
}
