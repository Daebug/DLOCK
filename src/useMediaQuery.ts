import { useSyncExternalStore } from "react";

/** Wide enough to show the entry list and an entry side by side (matches `App.css`). */
export const WIDE_QUERY = "(min-width: 1100px)";

/** Whether a CSS media query matches now; re-renders when it starts or stops matching. */
export function useMediaQuery(query: string): boolean {
  return useSyncExternalStore(
    (onChange) => {
      const list = window.matchMedia(query);
      list.addEventListener("change", onChange);
      return () => list.removeEventListener("change", onChange);
    },
    () => window.matchMedia(query).matches,
  );
}
