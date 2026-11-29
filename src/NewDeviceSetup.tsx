import { useEffect, useState } from "react";
import { PairingPanel } from "./PairingPanel";
import { PairLaptop } from "./PairLaptop";
import { isAndroid } from "./platform";
import { getVaultFromLaptop } from "./sync";
import { getVaultStatus } from "./vault";

/** How often the new laptop checks whether the phone's vault has arrived. */
const ARRIVAL_POLL_MS = 2000;

interface NewDeviceSetupProps {
  /** The vault file is here; unlock it with the master password. */
  onDone: () => void;
  onCancel: () => void;
}

/**
 * A device without a vault gets it from a paired device instead of creating a new one. Phone:
 * pair with the laptop, then download its vault. Laptop (after losing the old one): pair a phone,
 * which then sends its vault.
 */
export function NewDeviceSetup({ onDone, onCancel }: NewDeviceSetupProps) {
  const [paired, setPaired] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function download() {
    setBusy(true);
    setError(null);
    try {
      await getVaultFromLaptop();
      onDone();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  }

  // New laptop: wait for the phone to send its vault.
  useEffect(() => {
    if (isAndroid || paired === null) return;
    const timer = window.setInterval(() => {
      getVaultStatus().then(
        (status) => status.exists && onDone(),
        (err) => setError(String(err)),
      );
    }, ARRIVAL_POLL_MS);
    return () => window.clearInterval(timer);
  }, [paired]);

  if (paired === null) {
    return (
      <div className="vault-form">
        <h2>{isAndroid ? "Get my vault from the laptop" : "Receive my vault from a phone"}</h2>
        {isAndroid ? (
          <PairLaptop
            onPaired={(name) => {
              setPaired(name);
              void download();
            }}
            onCancel={onCancel}
          />
        ) : (
          <PairingPanel onPaired={setPaired} onCancel={onCancel} />
        )}
      </div>
    );
  }

  return (
    <div className="vault-form">
      <h2>{isAndroid ? "Get my vault from the laptop" : "Receive my vault from a phone"}</h2>
      {isAndroid ? (
        <>
          <p>{busy ? `Getting the vault from ${paired}…` : `Paired with ${paired}.`}</p>
          {!busy && error && (
            <button type="button" onClick={() => void download()}>
              Try again
            </button>
          )}
        </>
      ) : (
        <p>
          Paired with {paired}. Now on the phone, open DLOCK → Settings → Sync → Send my vault to this laptop. Keep
          DLOCK open here until the unlock screen appears.
        </p>
      )}
      <button type="button" className="secondary-button" onClick={onCancel} disabled={busy}>
        Back
      </button>
      {error && <p className="code-error">{error}</p>}
    </div>
  );
}
