import { useMemo, useState } from "react";
import { displayTitle, entrySubtitle, SortOrder } from "./entries";
import { formatCode, nextChange, secondsLeft } from "./otpCountdown";
import { useLiveCodes } from "./useLiveCodes";
import { useNotice } from "./useNotice";
import { copyField, EntrySummary, listOtpCodes } from "./vault";
import { Countdown } from "./VerificationCode";

interface CodeListProps {
  /** Entries to show (already filtered, searched and sorted), all with 2FA. */
  entries: EntrySummary[];
  sortOrder: SortOrder;
  onSelect: (id: string) => void;
}

/** The Codes view: each entry with its live 2FA code and a Copy button. */
export function CodeList({ entries, sortOrder, onSelect }: CodeListProps) {
  const { data: rows, error, now } = useLiveCodes(listOtpCodes, nextChange);
  const [notice, setNotice] = useNotice();
  const [copyError, setCopyError] = useState<string | null>(null);
  const rowsById = useMemo(() => new Map(rows?.map((row) => [row.id, row])), [rows]);

  async function handleCopy(id: string) {
    try {
      const seconds = await copyField(id, "otp");
      setCopyError(null);
      setNotice(`Code copied. The clipboard clears in ${seconds} s.`);
    } catch (err) {
      setCopyError(String(err));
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
              <button type="button" className="entry-row" onClick={() => onSelect(entry.id)}>
                <span className="entry-title">{displayTitle(entry)}</span>
                {subtitle && <span className="entry-subtitle">{subtitle}</span>}
              </button>
              <span className="code-cell">
                {row?.code ? (
                  <>
                    <span className="otp-code">{formatCode(row.code.code)}</span>
                    <Countdown seconds={secondsLeft(row.code.validUntil, now)} />
                    <button type="button" className="link-button" onClick={() => void handleCopy(entry.id)}>
                      Copy
                    </button>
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
