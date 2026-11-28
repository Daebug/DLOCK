import { formatCode, secondsLeft } from "./otpCountdown";
import { useLiveCodes } from "./useLiveCodes";
import { getOtpCode } from "./vault";

/** Seconds left at which the countdown turns red. */
export const ENDING_SECONDS = 5;

interface VerificationCodeProps {
  id: string;
  onCopy: () => void;
}

/** An entry's live 2FA code with its countdown. The code is computed in Rust from the secret. */
export function VerificationCode({ id, onCopy }: VerificationCodeProps) {
  const { data: code, error, now } = useLiveCodes(() => getOtpCode(id), (loaded) => loaded.validUntil);

  if (error) {
    return <span className="code-error">{error}</span>;
  }
  const left = code === null ? null : secondsLeft(code.validUntil, now);
  return (
    <span className="value-row">
      <span className="otp-code">{code === null ? "…" : formatCode(code.code)}</span>
      <span className="value-actions">
        {left !== null && <Countdown seconds={left} />}
        <button type="button" className="link-button" onClick={onCopy}>
          Copy
        </button>
      </span>
    </span>
  );
}

export function Countdown({ seconds }: { seconds: number }) {
  return (
    <span
      className={seconds <= ENDING_SECONDS ? "otp-countdown ending" : "otp-countdown"}
      aria-label={`${seconds} seconds left`}
    >
      {seconds} s
    </span>
  );
}
