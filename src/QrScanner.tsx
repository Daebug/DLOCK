import { useEffect, useRef, useState } from "react";
import { cameraProblem, dataUrlBase64, frameSize } from "./qrPicture";
import { decodeQrImage, QrKind } from "./vault";

/** Pause between two frames sent to Rust (one at a time, so a slow phone just checks fewer). */
const SCAN_INTERVAL_MS = 250;

const QR_NAMES: Record<QrKind, string> = {
  otp: "2FA",
  pairing: "laptop's pairing",
  share: "other device's sharing",
};

interface QrScannerProps {
  /** Which QR code to look for (default: a 2FA setup code). */
  kind?: QrKind;
  /** Called once with the QR's text; the camera is already stopped. */
  onFound: (link: string) => void;
  onCancel: () => void;
}

/**
 * A live camera view inside DLOCK (Android) that looks for a 2FA (or pairing / sharing) QR code. Frames are only held in
 * memory and decoded in Rust; nothing is saved. The camera stops when a code is found, on Cancel,
 * when the scanner closes, and when DLOCK goes to the background.
 */
export function QrScanner({ kind = "otp", onFound, onCancel }: QrScannerProps) {
  const video = useRef<HTMLVideoElement>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const callbacks = useRef({ onFound, onCancel });

  useEffect(() => {
    callbacks.current = { onFound, onCancel };
  });

  useEffect(() => {
    let stopped = false;
    let stream: MediaStream | null = null;
    let timer: number | undefined;
    const canvas = document.createElement("canvas");

    function stop() {
      stopped = true;
      window.clearTimeout(timer);
      stream?.getTracks().forEach((track) => track.stop());
    }

    /** The current frame as JPEG base64 text, or null before the first frame arrives. */
    function captureFrame(): string | null {
      const element = video.current;
      if (!element || element.readyState < HTMLMediaElement.HAVE_CURRENT_DATA || element.videoWidth === 0) {
        return null;
      }
      const size = frameSize(element.videoWidth, element.videoHeight);
      canvas.width = size.width;
      canvas.height = size.height;
      canvas.getContext("2d")?.drawImage(element, 0, 0, size.width, size.height);
      return dataUrlBase64(canvas.toDataURL("image/jpeg", 0.9));
    }

    async function scanFrame() {
      try {
        const frame = captureFrame();
        const link = frame === null ? null : await decodeQrImage(frame, kind);
        if (stopped) {
          return;
        }
        if (link !== null) {
          stop();
          callbacks.current.onFound(link);
          return;
        }
      } catch (err) {
        // E.g. a QR code of the other kind: say so and keep looking.
        if (!stopped) {
          setProblem(String(err));
        }
      }
      if (!stopped) {
        timer = window.setTimeout(() => void scanFrame(), SCAN_INTERVAL_MS);
      }
    }

    function handleVisibility() {
      if (document.hidden) {
        stop();
        callbacks.current.onCancel();
      }
    }

    async function start() {
      try {
        if (!navigator.mediaDevices?.getUserMedia) {
          throw new Error("getUserMedia is unavailable");
        }
        const media = await navigator.mediaDevices.getUserMedia({
          audio: false,
          video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } },
        });
        if (stopped) {
          media.getTracks().forEach((track) => track.stop());
          return;
        }
        stream = media;
        if (video.current) {
          video.current.srcObject = media;
          await video.current.play();
        }
        void scanFrame();
      } catch (err) {
        if (!stopped) {
          stop();
          setProblem(cameraProblem(err));
        }
      }
    }

    document.addEventListener("visibilitychange", handleVisibility);
    void start();
    return () => {
      document.removeEventListener("visibilitychange", handleVisibility);
      stop();
    };
  }, [kind]);

  return (
    <div className="qr-scanner">
      <video ref={video} muted playsInline aria-label="Camera view" />
      <span className="otp-actions">
        <span className="hint">Point the camera at the {QR_NAMES[kind]} QR code.</span>
        <button type="button" className="link-button" onClick={onCancel}>
          Cancel scan
        </button>
      </span>
      {problem && <span className="code-error">{problem}</span>}
    </div>
  );
}
