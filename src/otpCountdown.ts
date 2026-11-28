import type { OtpCodeRow } from "./vault";

/** Whole seconds until the code changes at `validUntil` (Unix seconds); never below 0. */
export function secondsLeft(validUntil: number, nowMs: number): number {
  return Math.max(0, Math.ceil(validUntil - nowMs / 1000));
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
