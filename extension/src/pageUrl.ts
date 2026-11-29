/**
 * Which pages DLOCK fills: web pages only. `http:` pages work but get a warning (what is typed
 * there can be read on the network). Which entries belong to a page is decided by the DLOCK app,
 * with the same rules as Android autofill.
 */
export type PageKind = "secure" | "insecure" | "unsupported";

export function pageKind(url: string | undefined): PageKind {
  if (!url) return "unsupported";
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return "unsupported";
  }
  if (!parsed.hostname) return "unsupported";
  if (parsed.protocol === "https:") return "secure";
  if (parsed.protocol === "http:") return "insecure";
  return "unsupported";
}

/** The page's host for messages (`www.` kept; DLOCK normalises it). */
export function pageHost(url: string): string {
  return new URL(url).hostname;
}
