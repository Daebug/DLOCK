import { FormEvent, useState } from "react";
import { JoinPreviewList } from "./JoinPreviewList";
import { isAndroid } from "./platform";
import { QrScanner } from "./QrScanner";
import { addSharedEntries, cancelShare, openShareFile, previewShare, scanShareQr } from "./share";
import { ShareQrPanel } from "./ShareQrPanel";
import { joinCounts, JoinPreview } from "./sync";

type Step = "method" | "showQr" | "scan" | "password" | "preview" | "done";

interface ReceiveShareProps {
  onClose: () => void;
}

/**
 * Receive entries another DLOCK shares: get the share (QR over Wi-Fi, or a file on Windows), open
 * it with the share password the other person tells you, check the preview, then add (add-only:
 * nothing already in this vault changes).
 */
export function ReceiveShare({ onClose }: ReceiveShareProps) {
  const [step, setStep] = useState<Step>("method");
  const [password, setPassword] = useState("");
  const [preview, setPreview] = useState<JoinPreview | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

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

  /** Leaving drops whatever was received and stops any QR. */
  async function close() {
    await cancelShare().catch(() => {});
    onClose();
  }

  function handleOpen(event: FormEvent) {
    event.preventDefault();
    void run(async () => {
      try {
        setPreview(await previewShare(password));
        setStep("preview");
      } finally {
        setPassword("");
      }
    });
  }

  const counts = preview ? joinCounts(preview) : null;

  return (
    <div className="share-screen">
      <button type="button" className="link-button" onClick={() => void close()}>
        ‹ All entries
      </button>
      <h2>Receive shared entries</h2>

      {step === "method" && (
        <>
          <p>On the other device, choose the entries to share and their share password first.</p>
          <div className="form-buttons">
            {isAndroid && (
              <button type="button" className="primary-button" onClick={() => setStep("scan")}>
                Scan the sender's code
              </button>
            )}
            <button type="button" className="secondary-button" onClick={() => setStep("showQr")}>
              Show my code
            </button>
            {!isAndroid && (
              <button
                type="button"
                className="secondary-button"
                disabled={busy}
                onClick={() =>
                  void run(async () => {
                    if (await openShareFile()) setStep("password");
                  })
                }
              >
                Open a shared file…
              </button>
            )}
          </div>
        </>
      )}

      {step === "showQr" && (
        <>
          <ShareQrPanel direction="receive" onDone={() => setStep("password")} />
          <div className="form-buttons">
            <button
              type="button"
              className="secondary-button"
              onClick={() => void cancelShare().finally(() => setStep("method"))}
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
              setStep("method");
              await scanShareQr(qr, "receive");
              setStep("password");
            })
          }
          onCancel={() => setStep("method")}
        />
      )}

      {step === "password" && (
        <form className="vault-form" onSubmit={handleOpen}>
          <p>Received. Type the share password the other person told you.</p>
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
          <div className="form-buttons">
            <button type="submit" className="primary-button" disabled={busy || password === ""}>
              {busy ? "Opening…" : "Open"}
            </button>
          </div>
        </form>
      )}

      {step === "preview" && preview && counts && (
        <>
          <p>
            {counts.new + counts.similar} entries will be added
            {counts.duplicate > 0 && `, ${counts.duplicate} are already here and skipped`}
            {counts.similar > 0 && `; ${counts.similar} look like entries already here, so check them later`}.
            Nothing already in your vault changes.
          </p>
          <JoinPreviewList preview={preview} />
          <div className="form-buttons">
            <button
              type="button"
              className="primary-button"
              disabled={busy || counts.new + counts.similar === 0}
              onClick={() =>
                void run(async () => {
                  const added = joinCounts(await addSharedEntries());
                  setNotice(`Added ${added.new + added.similar} entries.`);
                  setStep("done");
                })
              }
            >
              {busy ? "Adding…" : "Add entries"}
            </button>
            <button type="button" className="secondary-button" onClick={() => void close()} disabled={busy}>
              Cancel
            </button>
          </div>
        </>
      )}

      {step === "done" && notice && (
        <>
          <p>{notice}</p>
          <div className="form-buttons">
            <button type="button" className="primary-button" onClick={onClose}>
              Done
            </button>
          </div>
        </>
      )}

      {busy && step === "method" && <p>Receiving…</p>}
      {error && <p className="code-error">{error}</p>}
    </div>
  );
}
