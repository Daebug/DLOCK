import { useEffect, useState } from "react";

/** How long a short status message (e.g. "Copied") stays. */
const NOTICE_MS = 4000;

/** A status message that disappears by itself after a few seconds. */
export function useNotice() {
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (notice === null) {
      return;
    }
    const timer = setTimeout(() => setNotice(null), NOTICE_MS);
    return () => clearTimeout(timer);
  }, [notice]);

  return [notice, setNotice] as const;
}
