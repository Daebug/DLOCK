import { useEffect, useState } from "react";
import { QrImage } from "./QrImage";
import { ShareDirection, ShareQr, shareStatus, ShareStatus, showShareQr } from "./share";
import { minutesSeconds } from "./sync";

/** How often the screen checks whether the other device has connected. */
const POLL_MS = 1000;

interface ShareQrPanelProps {
  direction: ShareDirection;
  /** The exchange finished (sent, or received and waiting for the share password). */
  onDone: (status: ShareStatus) => void;
}

/** Shows this device's sharing QR and waits until the other device has scanned it and finished. */
export function ShareQrPanel({ direction, onDone }: ShareQrPanelProps) {
  const [qr, setQr] = useState<ShareQr | null>(null);
  const [expiresAt, setExpiresAt] = useState(0);
  const [now, setNow] = useState(Date.now());
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    let timer: number | undefined;
    showShareQr(direction).then(
      (shown) => {
        if (!active) return;
        setQr(shown);
        setExpiresAt(Date.now() + shown.validFor * 1000);
        timer = window.setInterval(() => {
          setNow(Date.now());
          shareStatus().then(
            (status) => {
              if (!active) return;
              if (status.state === "failed") setError(status.message);
              if (status.state === "failed" || status.state === "sent" || status.state === "received") {
                window.clearInterval(timer);
                if (status.state !== "failed") onDone(status);
              }
            },
            (err) => active && setError(String(err)),
          );
        }, POLL_MS);
      },
      (err) => active && setError(String(err)),
    );
    return () => {
      active = false;
      window.clearInterval(timer);
    };
    // One QR per mount: a new `onDone` from the parent doesn't start a new one.
  }, [direction]);

  if (error) {
    return <p className="code-error">{error}</p>;
  }
  if (!qr) {
    return <p>Preparing the code…</p>;
  }
  return (
    <>
      <QrImage qr={qr.qr} label="Sharing QR code" />
      <p>
        On the other device, open DLOCK → Share… → {direction === "send" ? "Receive" : "Send"}, then scan this code.
        It works once, for {minutesSeconds((expiresAt - now) / 1000)} more. Both devices must be on the same Wi-Fi.
      </p>
    </>
  );
}
