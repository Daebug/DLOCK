import { flushSync } from "react-dom";

/**
 * Runs a React state change as a View Transition (the browser cross-fades the old and new screen,
 * styled in App.css). Without the API (older WebView) or with reduced motion on, it just runs.
 */
export function withViewTransition(update: () => void) {
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduce || !("startViewTransition" in document)) {
    update();
    return;
  }
  // flushSync makes React draw the new screen inside the callback, so the browser captures it.
  document.startViewTransition(() => flushSync(update));
}
