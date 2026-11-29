import { FormEvent, useEffect, useMemo, useState } from "react";
import { autoType, autoTypeOrder } from "./autoType";
import { displayTitle, searchEntries, sortEntries } from "./entries";
import { EntrySummary, listEntries } from "./vault";

interface AutoTypePickerProps {
  /** Title of the window to type into. */
  windowTitle: string;
  onDone: () => void;
  onCancel: () => void;
}

/** Windows: pick the entry to type into the window where the auto-type hotkey was pressed. */
export function AutoTypePicker({ windowTitle, onDone, onCancel }: AutoTypePickerProps) {
  const [entries, setEntries] = useState<EntrySummary[] | null>(null);
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    listEntries().then(setEntries, (err) => setError(String(err)));
  }, []);

  const shown = useMemo(
    () => (entries ? autoTypeOrder(searchEntries(sortEntries(entries, "title"), query), windowTitle) : []),
    [entries, query, windowTitle],
  );

  async function pick(id: string) {
    setBusy(true);
    setError(null);
    try {
      await autoType(id);
      onDone();
    } catch (err) {
      setError(String(err));
      setBusy(false);
    }
  }

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (shown.length > 0) void pick(shown[0].id);
  }

  return (
    <div className="entry-details">
      <h2>Auto-type</h2>
      <p className="hint">
        Types the username, Tab and the password into “{windowTitle || "the window you were in"}”. Nothing is
        pressed afterwards.
      </p>
      <form onSubmit={handleSubmit}>
        <input
          type="search"
          className="search-input"
          placeholder="Search"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          autoFocus
          disabled={busy}
        />
      </form>
      {entries === null && !error && <p className="notice">Loading…</p>}
      <ul className="entry-list">
        {shown.map((entry) => (
          <li key={entry.id}>
            <button type="button" className="entry-row" onClick={() => void pick(entry.id)} disabled={busy}>
              <span className="entry-title">{displayTitle(entry)}</span>
              <span className="entry-subtitle">{entry.username}</span>
            </button>
          </li>
        ))}
      </ul>
      {error && <p className="error">{error}</p>}
      <button type="button" className="secondary-button" onClick={onCancel} disabled={busy}>
        Cancel
      </button>
    </div>
  );
}
