import { useEffect, useState } from "react";
import { displayTitle } from "./entries";
import { entriesMissing2fa, NOT_EXPORTED } from "./migrationItems";
import { EntrySummary, ImportedEntry, ImportResult, listEntries } from "./vault";

interface MigrationChecklistProps {
  /** The import just done, for the entries it points out; null when opened later. */
  result: ImportResult | null;
  onOpenEntry: (id: string) => void;
}

/**
 * What's left to move over from Apple Passwords by hand: items Apple doesn't export, entries the
 * import flagged, and sites without 2FA (read from the vault each time, so it shrinks as 2FA is
 * set up).
 */
export function MigrationChecklist({ result, onOpenEntry }: MigrationChecklistProps) {
  const [entries, setEntries] = useState<EntrySummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    listEntries().then(
      (loaded) => active && setEntries(loaded),
      (err) => active && setError(String(err)),
    );
    return () => {
      active = false;
    };
  }, []);

  const missing2fa = entries === null ? [] : entriesMissing2fa(entries);

  return (
    <div className="migration-checklist">
      <h3>Not in Apple's export</h3>
      <ul className="checklist">
        {NOT_EXPORTED.map(({ item, todo }) => (
          <li key={item}>
            <strong>{item}</strong>: {todo}
          </li>
        ))}
      </ul>

      {result && result.unreadableOtp.length > 0 && (
        <FlaggedEntries
          heading="2FA that couldn't be read"
          hint="Imported without 2FA. Set it up again for these sites (see below)."
          entries={result.unreadableOtp}
          onOpenEntry={onOpenEntry}
        />
      )}
      {result && result.similar.length > 0 && (
        <FlaggedEntries
          heading="Similar entries"
          hint="Same website and username as another entry, but a different password or 2FA. Keep the one that works and delete the other."
          entries={result.similar}
          onOpenEntry={onOpenEntry}
        />
      )}

      <h3>Sites without 2FA in DLOCK</h3>
      <p className="hint">
        For each site that offers 2FA: turn it on (or reset it) in the site's security settings, add the QR code
        or setup key in DLOCK (Edit → Set up 2FA), and sign in once with DLOCK's code. Keep Apple Passwords until
        every site works with DLOCK.
      </p>
      {error ? (
        <p className="error" role="alert">
          {error}
        </p>
      ) : entries === null ? (
        <p>Loading…</p>
      ) : missing2fa.length === 0 ? (
        <p className="empty">Every entry with a website has 2FA.</p>
      ) : (
        <EntryLinks entries={missing2fa} onOpenEntry={onOpenEntry} />
      )}
    </div>
  );
}

interface FlaggedEntriesProps {
  heading: string;
  hint: string;
  entries: ImportedEntry[];
  onOpenEntry: (id: string) => void;
}

function FlaggedEntries({ heading, hint, entries, onOpenEntry }: FlaggedEntriesProps) {
  return (
    <>
      <h3>{heading}</h3>
      <p className="hint">{hint}</p>
      <EntryLinks entries={entries} onOpenEntry={onOpenEntry} />
    </>
  );
}

function EntryLinks({ entries, onOpenEntry }: { entries: { id: string; title: string }[]; onOpenEntry: (id: string) => void }) {
  return (
    <ul className="entry-list">
      {entries.map((entry) => (
        <li key={entry.id}>
          <button type="button" className="entry-row" onClick={() => onOpenEntry(entry.id)}>
            <span className="entry-title">{displayTitle(entry)}</span>
          </button>
        </li>
      ))}
    </ul>
  );
}
