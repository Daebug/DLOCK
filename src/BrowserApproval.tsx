import { useEffect, useState } from "react";
import { answerBrowserApproval, ApprovalRequest, onBrowserApproval, pendingBrowserApproval } from "./browsers";

/**
 * Windows, while unlocked: asks whether a browser may use DLOCK's extension. Shown when a browser
 * asks, and when DLOCK is unlocked while one is waiting.
 */
export function BrowserApproval() {
  const [request, setRequest] = useState<ApprovalRequest | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const check = () => pendingBrowserApproval().then(setRequest, (err) => setError(String(err)));

  useEffect(() => {
    void check();
    const unlisten = onBrowserApproval(() => void check());
    return () => void unlisten.then((stop) => stop());
  }, []);

  async function answer(allow: boolean, code: string) {
    setBusy(true);
    setError(null);
    try {
      await answerBrowserApproval(allow, code);
      setRequest(null);
    } catch (err) {
      setError(String(err));
      // Another browser may have asked meanwhile: show its code instead.
      void check();
    } finally {
      setBusy(false);
    }
  }

  if (!request) return error ? <p className="error">{error}</p> : null;
  return (
    <div className="leftover-warning" role="alertdialog" aria-label="Browser connection">
      <p>
        <strong>{request.browser}</strong> wants to use DLOCK to fill passwords and 2FA codes.
      </p>
      <p>
        Allow it only if DLOCK's popup in that browser shows the code <strong>{request.code}</strong>.
      </p>
      <div className="value-actions">
        <button type="button" className="primary-button" onClick={() => void answer(true, request.code)} disabled={busy}>
          Allow
        </button>
        <button type="button" className="secondary-button" onClick={() => void answer(false, request.code)} disabled={busy}>
          Deny
        </button>
      </div>
      {error && <p className="code-error">{error}</p>}
    </div>
  );
}
