import { useEffect, useMemo, useState } from "react";
import { displayTitle, groupAudit } from "./entries";
import {
  AuditRow,
  checkLeakedPasswords,
  EntrySummary,
  getSettings,
  leakedPasswords,
  LeakRow,
  securityAudit,
} from "./vault";

/** One group of findings as shown; `detail` replaces the username under the title. */
interface AuditSection {
  title: string;
  hint: string;
  list: EntrySummary[];
  detail?: (entry: EntrySummary) => string;
}

interface SecurityListProps {
  entries: EntrySummary[];
  onSelect: (id: string) => void;
}

function times(count: number): string {
  return count === 1 ? "once" : `${count.toLocaleString()} times`;
}

/**
 * The Security section: weak and reused passwords and logins without 2FA (checked on this
 * device), plus leaked passwords when the optional online leak check is turned on and run.
 */
export function SecurityList({ entries, onSelect }: SecurityListProps) {
  const [rows, setRows] = useState<AuditRow[] | null>(null);
  // null: the leak check hasn't run since unlocking.
  const [leaks, setLeaks] = useState<LeakRow[] | null>(null);
  const [leakCheckOn, setLeakCheckOn] = useState(false);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([securityAudit(), leakedPasswords(), getSettings()]).then(
      ([found, leaked, settings]) => {
        if (!active) return;
        setRows(found);
        setLeaks(leaked);
        setLeakCheckOn(settings.breachCheck);
      },
      (err) => active && setError(String(err)),
    );
    return () => {
      active = false;
    };
  }, []);

  async function handleCheck() {
    setChecking(true);
    setError(null);
    try {
      setLeaks(await checkLeakedPasswords());
    } catch (err) {
      setError(String(err));
    } finally {
      setChecking(false);
    }
  }

  const groups = useMemo(
    () => (rows === null ? null : groupAudit(rows, leaks ?? [], entries)),
    [rows, leaks, entries],
  );
  const reusedWith = useMemo(() => new Map(rows?.map((row) => [row.id, row.reusedWith])), [rows]);
  const leakCounts = useMemo(() => new Map(leaks?.map((leak) => [leak.id, leak.count])), [leaks]);

  if (groups === null) {
    return error ? (
      <p className="error" role="alert">
        {error}
      </p>
    ) : (
      <p>Checking your passwords…</p>
    );
  }

  const sections: AuditSection[] = [
    {
      title: "Leaked passwords",
      hint: "These passwords appear in known data breaches. Change them now, on every site that uses them.",
      list: groups.leaked,
      detail: (entry) => `Seen ${times(leakCounts.get(entry.id) ?? 0)} in breaches`,
    },
    {
      title: "Weak passwords",
      hint: "Easy to guess. Change them to a generated password.",
      list: groups.weak,
    },
    {
      title: "Reused passwords",
      hint: "If one site leaks the password, the others are at risk. Give each login its own password.",
      list: groups.reused,
      detail: (entry) => {
        const others = reusedWith.get(entry.id) ?? 0;
        return others === 1 ? "Used by 1 other login" : `Used by ${others} other logins`;
      },
    },
    {
      title: "No 2FA",
      hint: "If the site offers two-factor authentication, turn it on and add the code to DLOCK.",
      list: groups.missingOtp,
    },
  ];
  const nothingFound = sections.every((section) => section.list.length === 0);

  return (
    <>
      <p className="hint">Weak, reused and 2FA checks run on this device only.</p>
      {leakCheckOn ? (
        <div className="form-buttons">
          <button type="button" className="secondary-button" onClick={() => void handleCheck()} disabled={checking}>
            {checking ? "Checking…" : leaks === null ? "Check for leaked passwords" : "Check again for leaks"}
          </button>
        </div>
      ) : (
        <p className="hint">To also check for leaked passwords online, turn it on in Settings → Security.</p>
      )}
      {leaks !== null && leaks.length === 0 && <p className="hint">No leaked passwords found.</p>}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}

      {nothingFound ? (
        <p className="empty">No security problems found.</p>
      ) : (
        sections.map(
          (section) =>
            section.list.length > 0 && (
              <section key={section.title} className="settings-section">
                <h3>
                  {section.title} ({section.list.length})
                </h3>
                <p className="hint">{section.hint}</p>
                <ul className="entry-list">
                  {section.list.map((entry) => {
                    const subtitle = section.detail?.(entry) ?? entry.username;
                    return (
                      <li key={entry.id}>
                        <button type="button" className="entry-row" onClick={() => onSelect(entry.id)}>
                          <span className="entry-title">{displayTitle(entry)}</span>
                          {subtitle && <span className="entry-subtitle">{subtitle}</span>}
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </section>
            ),
        )
      )}
    </>
  );
}
