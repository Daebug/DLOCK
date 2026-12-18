import { invoke } from "@tauri-apps/api/core";
import { listen, UnlistenFn } from "@tauri-apps/api/event";
import { ensureLocalNetwork } from "./androidPlugin";

/** Wi-Fi sync between the laptop (Windows, listens) and phones (Android, connect). */

/** The squares of a QR code, row by row (`true` = dark). */
export interface QrMatrix {
  size: number;
  dark: boolean[];
}

/** The laptop's pairing QR and how many seconds it stays valid. */
export interface PairingQr {
  qr: QrMatrix;
  validFor: number;
}

/** A pairing waiting to be confirmed: the other device's name and the 6-digit code. */
export interface PairingRequest {
  name: string;
  code: string;
}

/** A paired device (the laptop lists phones; a phone has its one laptop). */
export interface Device {
  /** Its public key as hex (not secret). */
  id: string;
  name: string;
  address: string | null;
  /** Unix seconds of the last finished sync. */
  lastSync: number | null;
}

export interface DevicesStatus {
  devices: Device[];
  /** Why phones can't connect right now, if they can't. */
  problem: string | null;
}

/** What a merge changed, by entry title (never field values). */
export interface MergeSummary {
  added: string[];
  changed: string[];
  deleted: string[];
  /** Entries whose 2FA was put back because the newer version had none. */
  keptOtp: string[];
}

/** One entry of this phone's vault in the first-sync preview (no secrets). */
export interface JoinRow {
  id: string;
  title: string;
  username: string;
  url: string;
  group: string;
  hasOtp: boolean;
  status: "new" | "duplicate" | "similar";
}

export interface JoinPreview {
  rows: JoinRow[];
}

export type SyncOutcome = { kind: "synced"; summary: MergeSummary } | { kind: "needsJoin" };

export type JoinStart = { kind: "needsPassword"; wrong: boolean } | { kind: "preview"; preview: JoinPreview };

/** The laptop's notice after a phone synced. */
export interface SyncNotice {
  device: string;
  summary: MergeSummary;
}

// Laptop (Windows)

export function startPairing(): Promise<PairingQr> {
  return invoke<PairingQr>("start_pairing");
}

export function pairingRequest(): Promise<PairingRequest | null> {
  return invoke<PairingRequest | null>("pairing_request");
}

export function stopPairing(): Promise<void> {
  return invoke("stop_pairing");
}

export function listDevices(): Promise<DevicesStatus> {
  return invoke<DevicesStatus>("list_devices");
}

/** Removes a paired phone: it can't connect any more. */
export function removeDevice(id: string): Promise<void> {
  return invoke("remove_device", { id });
}

/** Calls `handler` after a phone synced with this laptop. */
export function onVaultSynced(handler: (notice: SyncNotice) => void): Promise<UnlistenFn> {
  return listen<SyncNotice>("vault-synced", (event) => handler(event.payload));
}

// Either side

/**
 * "Pair" (laptop) / "Done" (phone) (`accept`) or "Cancel" for the pairing waiting on this
 * device. The laptop pairs only with `code`, typed from the phone's screen.
 */
export function confirmPairing(accept: boolean, code?: string): Promise<void> {
  return invoke("confirm_pairing", { accept, code: code ?? null });
}

// Phone (Android)

export async function pairWithLaptop(qr: string, name: string): Promise<PairingRequest> {
  await ensureLocalNetwork();
  return invoke<PairingRequest>("pair_with_laptop", { qr, name });
}

export function pairedLaptop(): Promise<Device | null> {
  return invoke<Device | null>("paired_laptop");
}

export async function getVaultFromLaptop(): Promise<void> {
  await ensureLocalNetwork();
  return invoke("get_vault_from_laptop");
}

export async function sendVaultToLaptop(): Promise<void> {
  await ensureLocalNetwork();
  return invoke("send_vault_to_laptop");
}

export async function syncNow(): Promise<SyncOutcome> {
  await ensureLocalNetwork();
  return invoke<SyncOutcome>("sync_now");
}

/** First sync: the preview, or a request for the laptop's master password. */
export async function prepareJoin(laptopPassword: string | null = null): Promise<JoinStart> {
  await ensureLocalNetwork();
  return invoke<JoinStart>("prepare_join", { laptopPassword });
}

/** "Combine": this phone's entries go into the laptop's vault, which this phone uses from now on. */
export function applyJoin(): Promise<JoinPreview> {
  return invoke<JoinPreview>("apply_join");
}

export function cancelJoin(): Promise<void> {
  return invoke("cancel_join");
}

export function forgetLaptop(): Promise<void> {
  return invoke("forget_laptop");
}

/** "2 added, 1 changed" style text for a merge, or that nothing changed. */
export function summaryText(summary: MergeSummary): string {
  const parts = [
    [summary.added.length, "added"],
    [summary.changed.length, "changed"],
    [summary.deleted.length, "deleted"],
    [summary.keptOtp.length, "kept their 2FA"],
  ]
    .filter(([count]) => count !== 0)
    .map(([count, what]) => `${count} ${what}`);
  return parts.length === 0 ? "nothing changed" : parts.join(", ");
}

/** How many preview rows have each status. */
export function joinCounts(preview: JoinPreview): Record<JoinRow["status"], number> {
  const counts = { new: 0, duplicate: 0, similar: 0 };
  preview.rows.forEach((row) => counts[row.status]++);
  return counts;
}

/** An SVG path drawing each dark square of the QR as a 1×1 square at its column and row. */
export function qrPath(qr: QrMatrix): string {
  const parts: string[] = [];
  qr.dark.forEach((dark, index) => {
    if (dark) parts.push(`M${index % qr.size} ${Math.floor(index / qr.size)}h1v1h-1z`);
  });
  return parts.join("");
}

/** "4:59" for 299 seconds. */
export function minutesSeconds(seconds: number): string {
  const whole = Math.max(0, Math.ceil(seconds));
  return `${Math.floor(whole / 60)}:${String(whole % 60).padStart(2, "0")}`;
}
