import { invoke } from "@tauri-apps/api/core";
import { isAndroid } from "./platform";

/**
 * Quick unlock: fingerprint on Android (DLOCK's Kotlin plugin), Windows Hello on Windows (app
 * commands with the same names and answers). Passwords never pass through here: they go straight
 * to Rust.
 */

const PREFIX = isAndroid ? "plugin:dlock-android|" : "";

/** What quick unlock is called on this device. */
export const QUICK_UNLOCK_NAME = isAndroid ? "fingerprint" : "Windows Hello";

export type QuickUnlockState = "off" | "unavailable" | "needsMasterPassword" | "ready";

/** Whether the user finished (`true`) or cancelled / chose the master password (`false`). */
interface Done {
  done: boolean;
}

export interface QuickUnlockStatus {
  state: QuickUnlockState;
  /** Android: a strong (Class 3) fingerprint is set up. Windows: Windows Hello is set up. */
  biometric: boolean;
}

export function quickUnlockStatus(): Promise<QuickUnlockStatus> {
  return invoke<QuickUnlockStatus>(`${PREFIX}quick_unlock_status`);
}

/** Shows the fingerprint / Windows Hello prompt and unlocks the vault; false if cancelled. */
export async function quickUnlock(): Promise<boolean> {
  return (await invoke<Done>(`${PREFIX}quick_unlock`)).done;
}

/** Shows the prompt and keeps the master password behind it; false if cancelled. */
export async function enableQuickUnlock(): Promise<boolean> {
  return (await invoke<Done>(`${PREFIX}enable_quick_unlock`)).done;
}

export async function disableQuickUnlock(): Promise<void> {
  await invoke(`${PREFIX}disable_quick_unlock`);
}

/**
 * After a master-password unlock: restarts the N days, or asks for a fingerprint / Windows Hello
 * once to make quick unlock work again (after a reboot, or after DLOCK started on Windows).
 */
export async function afterMasterUnlock(): Promise<void> {
  await invoke(`${PREFIX}after_master_unlock`);
}
