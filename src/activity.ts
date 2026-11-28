/** How often, at most, the UI tells Rust that the user is active. */
export const ACTIVITY_REPORT_INTERVAL_MS = 10_000;

/**
 * Wraps `report` so that calling the result often (on every tap or key press) runs `report` at
 * most once per `intervalMs`.
 */
export function throttle(report: () => void, intervalMs: number, now: () => number = Date.now): () => void {
  let last = -Infinity;
  return () => {
    const time = now();
    if (time - last >= intervalMs) {
      last = time;
      report();
    }
  };
}
