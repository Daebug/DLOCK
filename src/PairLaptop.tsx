import { useState } from "react";
import { formatCode } from "./otpCountdown";
import { QrScanner } from "./QrScanner";
import { confirmPairing, pairWithLaptop, PairingRequest } from "./sync";

interface PairLaptopProps {
  /** After "Codes match": the laptop's name. */
  onPaired: (name: string) => void;
  onCancel: () => void;
}

/**
 * Phone (Android): scans the laptop's pairing QR, then shows the 6-digit code to compare with the
 * laptop's screen.
 */
export function PairLaptop({ onPaired, onCancel }: PairLaptopProps) {
  const [name, setName] = useState("");
  const [scanning, setScanning] = useState(false);
  const [request, setRequest] = useState<PairingRequest | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleScanned(qr: string) {
    setScanning(false);
    setBusy(true);
    setError(null);
    try {
      setRequest(await pairWithLaptop(qr, name.trim()));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function answer(accept: boolean) {
    if (!request) return;
    setBusy(true);
    setError(null);
    try {
      await confirmPairing(accept);
      setRequest(null);
      if (accept) onPaired(request.name);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="pairing-panel">
      {request ? (
        <>
          <p>
            Pair with <strong>{request.name}</strong> only if the laptop shows{" "}
            <strong className="otp-code">{formatCode(request.code)}</strong>.
          </p>
          <p className="hint">Tap Codes match on the laptop too.</p>
          <div className="form-buttons">
            <button type="button" className="primary-button" onClick={() => void answer(true)} disabled={busy}>
              Codes match
            </button>
            <button type="button" className="secondary-button" onClick={() => void answer(false)} disabled={busy}>
              Cancel
            </button>
          </div>
        </>
      ) : scanning ? (
        <QrScanner kind="pairing" onFound={(qr) => void handleScanned(qr)} onCancel={() => setScanning(false)} />
      ) : (
        <>
          <label className="field">
            Name of this phone (shown on the laptop)
            <input
              value={name}
              onChange={(event) => setName(event.target.value)}
              placeholder="e.g. Xiaomi 11T"
              maxLength={60}
              disabled={busy}
            />
          </label>
          <p className="hint">On the laptop, open DLOCK → Settings → Devices → Add a device.</p>
          <div className="form-buttons">
            <button
              type="button"
              className="primary-button"
              onClick={() => setScanning(true)}
              disabled={busy || name.trim() === ""}
            >
              {busy ? "Connecting…" : "Scan the laptop's code"}
            </button>
            <button type="button" className="secondary-button" onClick={onCancel} disabled={busy}>
              Cancel
            </button>
          </div>
        </>
      )}
      {error && <p className="code-error">{error}</p>}
    </div>
  );
}
