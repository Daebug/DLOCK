import { invoke } from "@tauri-apps/api/core";
import { ensureLocalNetwork } from "./androidPlugin";
import { localDate } from "./backup";
import type { JoinPreview, QrMatrix } from "./sync";

/**
 * Sharing: chosen entries go once to another DLOCK on the same Wi-Fi (or into a file) as a separate
 * vault with its own share password. The device showing the QR waits; the other scans it.
 */

/** What the device showing the QR does. */
export type ShareDirection = "send" | "receive";

export type ShareStatus =
  | { state: "idle" }
  | { state: "waiting" }
  | { state: "sent" }
  | { state: "received" }
  | { state: "failed"; message: string };

export interface ShareQr {
  qr: QrMatrix;
  /** Seconds until the QR stops working. */
  validFor: number;
}

/** The shortest share password DLOCK accepts (it protects the entries in the file or on the way). */
export const MIN_SHARE_PASSWORD = 12;

/** Why the share password can't be used yet, or null. */
export function sharePasswordProblem(password: string): string | null {
  if (password.length < MIN_SHARE_PASSWORD) {
    return `Use at least ${MIN_SHARE_PASSWORD} characters (a generated passphrase is easiest to read out).`;
  }
  return null;
}

/** Adds or removes an id from the chosen entries, keeping the order they were chosen in. */
export function toggleChosen(chosen: readonly string[], id: string): string[] {
  return chosen.includes(id) ? chosen.filter((other) => other !== id) : [...chosen, id];
}

/** Builds the share from the chosen entries (takes a moment); resolves to how many it holds. */
export function prepareShare(ids: string[], password: string): Promise<number> {
  return invoke<number>("prepare_share", { ids, password });
}

/** Shows a QR and waits in the background for the other device (Android asks for local network access first). */
export async function showShareQr(direction: ShareDirection): Promise<ShareQr> {
  await ensureLocalNetwork();
  return invoke<ShareQr>("show_share_qr", { direction });
}

export function shareStatus(): Promise<ShareStatus> {
  return invoke<ShareStatus>("share_status");
}

/**
 * After scanning the other device's QR: receives its share, or sends the prepared one. `doing` is
 * what this screen is for; a QR from a device doing the same is refused.
 */
export async function scanShareQr(qr: string, doing: ShareDirection): Promise<ShareStatus> {
  await ensureLocalNetwork();
  return invoke<ShareStatus>("scan_share_qr", { qr, doing });
}

/** Opens the received share with its share password; resolves to what adding it would do. */
export function previewShare(password: string): Promise<JoinPreview> {
  return invoke<JoinPreview>("preview_share", { password });
}

export function addSharedEntries(): Promise<JoinPreview> {
  return invoke<JoinPreview>("add_shared_entries");
}

export function cancelShare(): Promise<void> {
  return invoke("cancel_share");
}

/** Windows: saves the prepared share as a .kdbx file; null if the dialog was closed. */
export function saveShareFile(): Promise<string | null> {
  return invoke<string | null>("save_share_file", { today: localDate(new Date()) });
}

/** Windows: picks a shared .kdbx file to receive; false if the dialog was closed. */
export function openShareFile(): Promise<boolean> {
  return invoke<boolean>("open_share_file");
}
