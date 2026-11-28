import { ClipboardEvent, useRef, useState } from "react";
import { describeOtp, OtpFormValue } from "./entryFormValues";
import { isAndroid } from "./platform";
import { NO_QR_FOUND, pastedPicture, pictureBase64, pictureProblem } from "./qrPicture";
import { QrScanner } from "./QrScanner";
import { decodeQrImage, OtpInfo } from "./vault";

interface OtpFormSectionProps {
  /** The entry's saved 2FA (null for a new entry or one without 2FA). */
  current: OtpInfo | null;
  /** Why the saved 2FA can't be read, if it can't. */
  currentError: string | null;
  value: OtpFormValue;
  onChange: (value: OtpFormValue) => void;
  disabled: boolean;
}

/**
 * The entry form's 2FA part. The saved secret is never loaded: changing 2FA means entering a new
 * key or link (typed, pasted, or read from a QR-code picture), and removing only happens when the
 * form is saved.
 */
export function OtpFormSection({ current, currentError, value, onChange, disabled }: OtpFormSectionProps) {
  const [reading, setReading] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [qrError, setQrError] = useState<string | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  const keep = () => {
    setQrError(null);
    setScanning(false);
    onChange({ mode: "keep" });
  };
  const startSetup = () => onChange({ mode: "set", text: "" });
  const hasSaved = current !== null || currentError !== null;
  const busy = disabled || reading || scanning;

  /** Decodes the QR code in a picture (in Rust) and puts its link in the field. */
  async function readPicture(file: File) {
    const problem = pictureProblem(file);
    setQrError(problem);
    if (problem) {
      return;
    }
    setReading(true);
    try {
      const link = await decodeQrImage(await pictureBase64(file));
      if (link === null) {
        setQrError(NO_QR_FOUND);
      } else {
        onChange({ mode: "set", text: link });
      }
    } catch (err) {
      setQrError(err instanceof Error ? err.message : String(err));
    } finally {
      setReading(false);
    }
  }

  function startScan() {
    setQrError(null);
    setScanning(true);
  }

  function handleScanned(link: string) {
    setScanning(false);
    onChange({ mode: "set", text: link });
  }

  function handleFileChosen(input: HTMLInputElement) {
    const file = input.files?.[0];
    // Cleared so choosing the same picture again still triggers a change.
    input.value = "";
    if (file) {
      void readPicture(file);
    }
  }

  /** A pasted screenshot is read as a QR code; pasted text goes into the field as usual. */
  function handlePaste(event: ClipboardEvent<HTMLInputElement>) {
    const picture = pastedPicture(event.clipboardData.files);
    if (picture) {
      event.preventDefault();
      void readPicture(picture);
    }
  }

  return (
    <div className="field otp-section">
      Two-factor authentication
      {value.mode === "set" ? (
        <>
          <input
            type="text"
            value={value.text}
            onChange={(event) => onChange({ mode: "set", text: event.target.value })}
            onPaste={handlePaste}
            placeholder="Setup key or otpauth:// link"
            aria-label="2FA setup key or otpauth:// link"
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            disabled={busy}
          />
          <span className="otp-actions">
            {isAndroid && (
              <button type="button" className="link-button" onClick={startScan} disabled={busy}>
                Scan QR code
              </button>
            )}
            <button type="button" className="link-button" onClick={() => fileInput.current?.click()} disabled={busy}>
              {isAndroid ? "Choose QR image" : "Choose QR image…"}
            </button>
            <button type="button" className="link-button" onClick={keep} disabled={busy}>
              Cancel 2FA setup
            </button>
          </span>
          {scanning && <QrScanner onFound={handleScanned} onCancel={() => setScanning(false)} />}
          {!isAndroid && <span className="hint">Or paste a screenshot of the QR code here (Ctrl+V).</span>}
          {reading && <span className="hint">Reading the QR code…</span>}
          {qrError && <span className="code-error">{qrError}</span>}
          <input
            ref={fileInput}
            type="file"
            accept="image/png,image/jpeg"
            hidden
            onChange={(event) => handleFileChosen(event.currentTarget)}
          />
        </>
      ) : value.mode === "remove" ? (
        <span className="otp-actions">
          <span className="otp-status">2FA will be removed when you save.</span>
          <button type="button" className="link-button" onClick={keep} disabled={disabled}>
            Undo
          </button>
        </span>
      ) : hasSaved ? (
        <span className="otp-actions">
          {current ? (
            <span className="otp-status">{describeOtp(current)}</span>
          ) : (
            <span className="code-error">Can't read the saved 2FA: {currentError}</span>
          )}
          <button type="button" className="link-button" onClick={startSetup} disabled={disabled}>
            {current ? "Change…" : "Replace…"}
          </button>
          <button
            type="button"
            className="link-button"
            onClick={() => onChange({ mode: "remove" })}
            disabled={disabled}
          >
            Remove
          </button>
        </span>
      ) : (
        <span className="otp-actions">
          <button type="button" className="link-button" onClick={startSetup} disabled={disabled}>
            Set up 2FA…
          </button>
        </span>
      )}
    </div>
  );
}
