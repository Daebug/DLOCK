import { useEffect, useRef, useState } from "react";
import { isExpired } from "./otpCountdown";

/** How often the countdown updates. */
const TICK_MS = 1000;

/**
 * Loads 2FA code data and loads it again once it expires. The clock ticks every second while the
 * component is shown, so the countdown stays current and a code that expired while Android paused
 * the app is replaced on the next tick. Only one request runs at a time; after an error it stops
 * (the screen shows the error) instead of retrying every second.
 *
 * `validUntil` returns when the loaded data expires (Unix seconds), or null if it never does.
 */
export function useLiveCodes<T>(load: () => Promise<T>, validUntil: (data: T) => number | null) {
  const [now, setNow] = useState(() => Date.now());
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const loading = useRef(false);
  const mounted = useRef(true);
  // Kept in a ref so callers can pass a new arrow function on every render.
  const loadRef = useRef(load);
  useEffect(() => {
    loadRef.current = load;
  });

  useEffect(() => {
    mounted.current = true;
    const timer = setInterval(() => setNow(Date.now()), TICK_MS);
    return () => {
      mounted.current = false;
      clearInterval(timer);
    };
  }, []);

  const until = data === null ? null : validUntil(data);
  const due = error === null && (data === null || (until !== null && isExpired(until, now)));

  useEffect(() => {
    if (!due || loading.current) {
      return;
    }
    loading.current = true;
    loadRef.current().then(
      (loaded) => {
        if (mounted.current) {
          setData(loaded);
          setNow(Date.now());
        }
      },
      (err) => mounted.current && setError(String(err)),
    ).finally(() => {
      loading.current = false;
    });
  }, [due, now]);

  return { data, error, now };
}
