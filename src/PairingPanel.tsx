import { useEffect, useRef, useState } from "react";
import { formatCode } from "./otpCountdown";
import { confirmPairing, minutesSeconds, PairingQr, pairingRequest, PairingRequest, qrPath, startPairing, stopPairing } from "./sync";

/** How often the laptop checks whether a phone has scanned the code. */
const POLL_MS = 1000;
/** White border around the QR, in squares (QR readers need it). */
const QUIET_ZONE = 4;

interface PairingPanelProps {
  /** After "Codes match": the phone's name. */
  onPaired: (name: string) => void;
  onCancel: () => void;
}

/**
 * Laptop (Windows): shows the pairing QR for a phone to scan, then the phone's 6-digit code to
 * compare. The QR works once and for a few minutes.
 */
export function PairingPanel({ onPaired, onCancel }: PairingPanelProps) {
  const [qr, setQr] = useState<PairingQr | null>(null);
  const [expiresAt, setExpiresAt] = useState(0);
  const [now, setNow] = useState(Date.now());
  const [request, setRequest] = useState<PairingRequest | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Each new code replaces the last one in Rust, so make it once (StrictMode runs effects twice).
  const started = useRef(false);

  async function showNewCode() {
    setError(null);
    setRequest(null);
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
      await confirmPairing(accept);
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
          <p>
            Tap Codes match only if the phone shows <strong className="otp-code">{formatCode(request.code)}</strong>.
          </p>
          <div className="form-buttons">
            <button type="button" className="primary-button" onClick={() => void answer(true)} disabled={busy}>
              Codes match
            </button>
            <button type="button" className="secondary-button" onClick={() => void answer(false)} disabled={busy}>
              Cancel
            </button>
          </div>
        </>
      ) : qr && now < expiresAt ? (
        <>
          <svg
            className="pairing-qr"
            viewBox={`${-QUIET_ZONE} ${-QUIET_ZONE} ${qr.qr.size + 2 * QUIET_ZONE} ${qr.qr.size + 2 * QUIET_ZONE}`}
            shapeRendering="crispEdges"
            role="img"
            aria-label="Pairing QR code"
          >
            <rect x={-QUIET_ZONE} y={-QUIET_ZONE} width="100%" height="100%" fill="#ffffff" />
            <path d={qrPath(qr.qr)} fill="#000000" />
          </svg>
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
