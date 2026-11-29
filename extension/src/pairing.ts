/**
 * Pairing with the DLOCK app: this browser profile's random key and the short code shown both here
 * and in DLOCK's approval banner. DLOCK works the code out the same way (`browser.rs`).
 */

/** A new random key: 32 bytes from the browser's secure random source, as 64 hex digits. */
export function newKey(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return toHex(bytes);
}

/** "ABC-123": the first 6 hex digits of SHA-256(key in lower case), upper case. */
export async function pairingCode(key: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(key.toLowerCase()));
  const code = toHex(new Uint8Array(digest)).slice(0, 6).toUpperCase();
  return `${code.slice(0, 3)}-${code.slice(3)}`;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
