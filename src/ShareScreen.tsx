import { useEffect, useMemo, useState } from "react";
import { displayTitle, searchEntries, sortEntries } from "./entries";
import { PasswordGenerator } from "./PasswordGenerator";
import { isAndroid } from "./platform";
import { QrScanner } from "./QrScanner";
import { cancelShare, prepareShare, saveShareFile, scanShareQr, sharePasswordProblem, toggleChosen } from "./share";
import { ShareQrPanel } from "./ShareQrPanel";
import { EntrySummary, listEntries } from "./vault";

type Step = "choose" | "password" | "send" | "showQr" | "scan" | "done";

interface ShareScreenProps {
  /** Entries chosen already (sharing from an entry's details). */
  initialIds: string[];
  /** Receiving instead of sending. */
  onReceive: () => void;
  onClose: () => void;
}

/**
 * Send entries once to another DLOCK: choose them, set a share password (told to the other person
 * yourself), then show a QR / scan theirs, or (Windows) save the share as a file.
 */
export function ShareScreen({ initialIds, onReceive, onClose }: ShareScreenProps) {
  const [entries, setEntries] = useState<EntrySummary[] | null>(null);
  const [chosen, setChosen] = useState<string[]>(initialIds);
  const [query, setQuery] = useState("");
  const [password, setPassword] = useState("");
  const [generatorOpen, setGeneratorOpen] = useState(false);
  const [step, setStep] = useState<Step>(initialIds.length > 0 ? "password" : "choose");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    listEntries().then(setEntries, (err) => setError(String(err)));
  }, []);

  const shown = useMemo(
    () => (entries === null ? [] : sortEntries(searchEntries(entries, query), "title")),
    [entries, query],
  );

  /** Leaving drops the prepared share and stops any QR. */
  async function close() {
    await cancelShare().catch(() => {});
    onClose();
  }

  async function run(work: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  const passwordProblem = sharePasswordProblem(password);
  const finished = (how: string) => {
    setNotice(`${how} Tell the other person the share password yourself (not in the same message as a file).`);
    setStep("done");
  };

  return (
    <div className="share-screen">
      <button type="button" className="link-button" onClick={() => void close()}>
        ‹ All entries
      </button>
      <h2>Share entries</h2>
      <p className="hint">
        The chosen entries are copied into a separate vault locked with a share password, and sent once to another
        DLOCK on the same Wi-Fi. Changes you make later aren't shared.{" "}
        <button type="button" className="link-button" onClick={onReceive}>
          Receive shared entries instead
        </button>
      </p>

      {step === "choose" && (
        <>
          <input
            type="search"
            className="search-input"
            placeholder="Search"
            aria-label="Search entries"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            autoComplete="off"
            spellCheck={false}
          />
          {entries === null ? (
            <p>Loading…</p>
          ) : (
            <ul className="entry-list">
              {shown.map((entry) => (
                <li key={entry.id}>
                  <label className="entry-row share-choice">
                    <input
                      type="checkbox"
                      checked={chosen.includes(entry.id)}
                      onChange={() => setChosen((current) => toggleChosen(current, entry.id))}
                    />
                    <span className="entry-title">{displayTitle(entry)}</span>
                    {entry.username && <span className="entry-subtitle">{entry.username}</span>}
                  </label>
                </li>
              ))}
            </ul>
          )}
          <div className="form-buttons">
            <button
              type="button"
              className="primary-button"
              onClick={() => setStep("password")}
              disabled={chosen.length === 0}
            >
              Next ({chosen.length} chosen)
            </button>
          </div>
        </>
      )}

      {step === "password" && (
        <>
          <p>
            {chosen.length === 1 ? "1 entry" : `${chosen.length} entries`} chosen, with their passwords, 2FA codes
            and notes.{" "}
            <button type="button" className="link-button" onClick={() => setStep("choose")} disabled={busy}>
              Change
            </button>
          </p>
          <label className="field">
            Share password
            <input
              type="text"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete="off"
              spellCheck={false}
              disabled={busy}
            />
          </label>
          {generatorOpen ? (
            <PasswordGenerator
              onUse={(generated) => {
                setPassword(generated);
                setGeneratorOpen(false);
              }}
              onClose={() => setGeneratorOpen(false)}
            />
          ) : (
            <button
              type="button"
              className="link-button generate-link"
              onClick={() => setGeneratorOpen(true)}
              disabled={busy}
            >
              Generate a passphrase…
            </button>
          )}
          <p className="hint">
            Not your master password. The other person needs it to open what you send, so pick one you can read out
            to them.
          </p>
          {password && passwordProblem && <p className="hint">{passwordProblem}</p>}
          <div className="form-buttons">
            <button
              type="button"
              className="primary-button"
              disabled={busy || passwordProblem !== null}
              onClick={() =>
                void run(async () => {
                  await prepareShare(chosen, password);
                  setStep("send");
                })
              }
            >
              {busy ? "Preparing…" : "Next"}
            </button>
          </div>
        </>
      )}

      {step === "send" && (
        <>
          <p>Ready to send. How should it get to the other device?</p>
          <div className="form-buttons">
            {isAndroid && (
              <button type="button" className="primary-button" onClick={() => setStep("scan")} disabled={busy}>
                Scan the receiver's code
              </button>
            )}
            <button type="button" className="secondary-button" onClick={() => setStep("showQr")} disabled={busy}>
              Show my code
            </button>
            {!isAndroid && (
              <button
                type="button"
                className="secondary-button"
                disabled={busy}
                onClick={() =>
                  void run(async () => {
                    const saved = await saveShareFile();
                    if (saved) finished(`Saved to ${saved}. It opens with the share password in DLOCK or KeePassXC.`);
                  })
                }
              >
                Save as a file…
              </button>
            )}
          </div>
        </>
      )}

      {step === "showQr" && (
        <>
          <ShareQrPanel direction="send" onDone={() => finished("Sent.")} />
          <div className="form-buttons">
            <button
              type="button"
              className="secondary-button"
              onClick={() => void cancelShare().finally(() => setStep("password"))}
            >
              Back
            </button>
          </div>
        </>
      )}

      {step === "scan" && (
        <QrScanner
          kind="share"
          onFound={(qr) =>
            void run(async () => {
              setStep("send");
              await scanShareQr(qr, "send");
              finished("Sent.");
            })
          }
          onCancel={() => setStep("send")}
        />
      )}

      {step === "done" && notice && (
        <>
          <p>{notice}</p>
          <div className="form-buttons">
            <button type="button" className="primary-button" onClick={() => void close()}>
              Done
            </button>
          </div>
        </>
      )}

      {busy && step === "send" && <p>Sending…</p>}
      {error && <p className="code-error">{error}</p>}
    </div>
  );
}
