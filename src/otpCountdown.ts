import type { OtpCodeRow } from "./vault";

/** Whole seconds until the code changes at `validUntil` (Unix seconds); never below 0. */
export function secondsLeft(validUntil: number, nowMs: number): number {
  return Math.max(0, Math.ceil(validUntil - nowMs / 1000));
}

/**
 * How much of the code's lifetime is left, from 1 (just made) to 0 (changing now), for the
 * countdown ring. `period` is the code's lifetime in seconds.
 */
export function ringFraction(validUntil: number, period: number, nowMs: number): number {
  if (period <= 0) {
    return 0;
  }
  const left = (validUntil * 1000 - nowMs) / (period * 1000);
  return Math.min(1, Math.max(0, left));
}

/** Whether a code that changes at `validUntil` (Unix seconds) has been replaced. */
export function isExpired(validUntil: number, nowMs: number): boolean {
  return nowMs >= validUntil * 1000;
}

/** When the first of these codes changes (Unix seconds), or null if none has a code. */
export function nextChange(rows: readonly OtpCodeRow[]): number | null {
  const times = rows.flatMap((row) => (row.code ? [row.code.validUntil] : []));
  return times.length === 0 ? null : Math.min(...times);
}

/** Splits a code in two for reading: "123 456", "123 4567", "1234 5678". */
export function formatCode(code: string): string {
  if (code.length < 6) {
    return code;
  }
  const half = Math.floor(code.length / 2);
  return `${code.slice(0, half)} ${code.slice(half)}`;
}
