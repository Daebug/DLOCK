import { useEffect, useRef, useState } from "react";
import { QrImage } from "./QrImage";
import { confirmPairing, minutesSeconds, PairingQr, pairingRequest, PairingRequest, startPairing, stopPairing } from "./sync";

/** How often the laptop checks whether a phone has scanned the code. */
const POLL_MS = 1000;

interface PairingPanelProps {
  /** After "Pair": the phone's name. */
  onPaired: (name: string) => void;
  onCancel: () => void;
}

/**
 * Laptop (Windows): shows the pairing QR for a phone to scan, then asks for the 6-digit code the
 * phone shows. The laptop doesn't show that code: someone who scanned the QR before your phone
 * can't pair, because your phone never shows their code. The QR works once and for a few minutes.
 */
export function PairingPanel({ onPaired, onCancel }: PairingPanelProps) {
  const [qr, setQr] = useState<PairingQr | null>(null);
  const [expiresAt, setExpiresAt] = useState(0);
  const [now, setNow] = useState(Date.now());
  const [request, setRequest] = useState<PairingRequest | null>(null);
  const [typedCode, setTypedCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Each new code replaces the last one in Rust, so make it once (StrictMode runs effects twice).
  const started = useRef(false);

  async function showNewCode() {
    setError(null);
    setRequest(null);
    setTypedCode("");
    try {
      const next = await startPairing();
      setQr(next);
      setExpiresAt(Date.now() + next.validFor * 1000);
    } catch (err) {
      setError(String(err));
    }
  }

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    void showNewCode();
  }, []);

  const waiting = qr !== null && request === null && now < expiresAt;
  useEffect(() => {
    if (!waiting) return;
    const timer = window.setInterval(() => {
      setNow(Date.now());
      pairingRequest().then(setRequest, (err) => setError(String(err)));
    }, POLL_MS);
    return () => window.clearInterval(timer);
  }, [waiting]);

  async function answer(accept: boolean) {
    if (!request) return;
    setBusy(true);
    setError(null);
    try {
      await confirmPairing(accept, accept ? typedCode : undefined);
      if (accept) onPaired(request.name);
      else void showNewCode();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function cancel() {
    await stopPairing().catch(() => {});
    onCancel();
  }

  return (
    <div className="pairing-panel">
      {request ? (
        <>
          <p>
            <strong>{request.name}</strong> wants to pair with this laptop.
          </p>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              void answer(true);
            }}
          >
            <label className="field">
              Type the 6-digit code your phone shows
              <input
                value={typedCode}
                onChange={(event) => setTypedCode(event.target.value.replace(/[^\d ]/g, ""))}
                inputMode="numeric"
                autoComplete="off"
                maxLength={7}
                autoFocus
                disabled={busy}
              />
            </label>
            <p className="hint">If your phone shows no code, or another name than yours, press Cancel.</p>
            <div className="form-buttons">
              <button type="submit" className="primary-button" disabled={busy || typedCode.replace(/ /g, "").length !== 6}>
                Pair
              </button>
              <button type="button" className="secondary-button" onClick={() => void answer(false)} disabled={busy}>
                Cancel
              </button>
            </div>
          </form>
        </>
      ) : qr && now < expiresAt ? (
        <>
          <QrImage qr={qr.qr} label="Pairing QR code" />
          <p>
            On the phone, open DLOCK → Settings → Sync → Pair with laptop (or "Get my vault from the laptop" on a new
            phone) and scan this code. It works once, for {minutesSeconds((expiresAt - now) / 1000)} more.
          </p>
          <p className="hint">
            The first time, Windows Firewall asks about DLOCK: allow it on <strong>private networks</strong> only.
            Both devices must be on the same Wi-Fi.
          </p>
          <div className="form-buttons">
            <button type="button" className="secondary-button" onClick={() => void cancel()}>
              Cancel
            </button>
          </div>
        </>
      ) : qr ? (
        <>
          <p>The pairing code expired.</p>
          <div className="form-buttons">
            <button type="button" className="primary-button" onClick={() => void showNewCode()}>
              Show a new code
            </button>
            <button type="button" className="secondary-button" onClick={() => void cancel()}>
              Cancel
            </button>
          </div>
        </>
      ) : (
        !error && <p>Making the pairing code…</p>
      )}
      {error && (
        <>
          <p className="code-error">{error}</p>
          {!qr && (
            <div className="form-buttons">
              <button type="button" className="secondary-button" onClick={() => void cancel()}>
                Cancel
              </button>
            </div>
          )}
        </>
      )}
    </div>
  );
}
