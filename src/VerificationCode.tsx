import { CopyButton } from "./CopyButton";
import { formatCode, ringFraction, secondsLeft } from "./otpCountdown";
import { useLiveCodes } from "./useLiveCodes";
import { getOtpCode } from "./vault";

/** Seconds left at which the countdown turns red. */
export const ENDING_SECONDS = 5;

interface VerificationCodeProps {
  id: string;
  /** Copies the code; resolves to whether it worked. */
  onCopy: () => Promise<boolean>;
}

/** An entry's live 2FA code with its countdown. The code is computed in Rust from the secret. */
export function VerificationCode({ id, onCopy }: VerificationCodeProps) {
  const { data: code, error, now } = useLiveCodes(() => getOtpCode(id), (loaded) => loaded.validUntil);

  if (error) {
    return <span className="code-error">{error}</span>;
  }
  return (
    <span className="value-row">
      {/* Keyed by the code, so a new code fades in (App.css). */}
      <span key={code?.code} className="otp-code">
        {code === null ? "…" : formatCode(code.code)}
      </span>
      <span className="value-actions">
        {code !== null && <Countdown validUntil={code.validUntil} period={code.period} now={now} />}
        <CopyButton onCopy={onCopy} />
      </span>
    </span>
  );
}

interface CountdownProps {
  /** When the code changes (Unix seconds). */
  validUntil: number;
  /** The code's lifetime in seconds. */
  period: number;
  /** The current time (ms), ticking every second. */
  now: number;
}

/** Seconds until the code changes, with a ring that drains over the code's lifetime. */
export function Countdown({ validUntil, period, now }: CountdownProps) {
  const seconds = secondsLeft(validUntil, now);
  return (
    <span
      className={seconds <= ENDING_SECONDS ? "otp-countdown ending" : "otp-countdown"}
      aria-label={`${seconds} seconds left`}
    >
      <svg className="otp-ring" viewBox="0 0 20 20" aria-hidden="true" focusable="false">
        <circle className="otp-ring-track" cx="10" cy="10" r="8" />
        <circle
          className="otp-ring-arc"
          cx="10"
          cy="10"
          r="8"
          pathLength="1"
          strokeDasharray="1"
          strokeDashoffset={1 - ringFraction(validUntil, period, now)}
        />
      </svg>
      {seconds} s
    </span>
  );
}
