import { useMemo, useState } from "react";
import { CopyButton } from "./CopyButton";
import { displayTitle, entryInitial, entrySubtitle, SortOrder } from "./entries";
import { formatCode, nextChange } from "./otpCountdown";
import { useLiveCodes } from "./useLiveCodes";
import { useNotice } from "./useNotice";
import { copyField, EntrySummary, listOtpCodes } from "./vault";
import { Countdown } from "./VerificationCode";

interface CodeListProps {
  /** Entries to show (already filtered, searched and sorted), all with 2FA. */
  entries: EntrySummary[];
  sortOrder: SortOrder;
  /** The entry open beside the list (wide screens), highlighted. */
  selectedId: string | null;
  onSelect: (id: string) => void;
}

/** The Codes view: each entry with its live 2FA code and a Copy button. */
export function CodeList({ entries, sortOrder, selectedId, onSelect }: CodeListProps) {
  const { data: rows, error, now } = useLiveCodes(listOtpCodes, nextChange);
  const [notice, setNotice] = useNotice();
  const [copyError, setCopyError] = useState<string | null>(null);
  const rowsById = useMemo(() => new Map(rows?.map((row) => [row.id, row])), [rows]);

  /** Copies an entry's code; returns whether it worked (an error is shown here). */
  async function handleCopy(id: string): Promise<boolean> {
    try {
      const seconds = await copyField(id, "otp");
      setCopyError(null);
      setNotice(`Code copied. The clipboard clears in ${seconds} s.`);
      return true;
    } catch (err) {
      setCopyError(String(err));
      return false;
    }
  }

  if (error) {
    return (
      <p className="error" role="alert">
        {error}
      </p>
    );
  }
  if (rows === null) {
    return <p>Loading…</p>;
  }

  return (
    <>
      {notice && (
        <p className="notice" role="status">
          {notice}
        </p>
      )}
      {copyError && (
        <p className="error" role="alert">
          {copyError}
        </p>
      )}
      <ul className="entry-list">
        {entries.map((entry) => {
          const row = rowsById.get(entry.id);
          const subtitle = entrySubtitle(entry, sortOrder);
          return (
            <li key={entry.id} className="code-row">
              <button
                type="button"
                className={entry.id === selectedId ? "entry-row selected" : "entry-row"}
                aria-current={entry.id === selectedId ? "true" : undefined}
                onClick={() => onSelect(entry.id)}
              >
                <span className="avatar" aria-hidden="true">
                  {entryInitial(entry)}
                </span>
                <span className="entry-title">{displayTitle(entry)}</span>
                {subtitle && <span className="entry-subtitle">{subtitle}</span>}
              </button>
              <span className="code-cell">
                {row?.code ? (
                  <>
                    <span key={row.code.code} className="otp-code">
                      {formatCode(row.code.code)}
                    </span>
                    <Countdown validUntil={row.code.validUntil} period={row.code.period} now={now} />
                    <CopyButton onCopy={() => handleCopy(entry.id)} />
                  </>
                ) : (
                  <span className="code-error">{row?.error ?? "Unavailable"}</span>
                )}
              </span>
            </li>
          );
        })}
      </ul>
    </>
  );
}
