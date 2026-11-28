import { invoke } from "@tauri-apps/api/core";

/**
 * DLOCK's Android plugin (Kotlin, `plugins/tauri-plugin-dlock-android`). Only call these on
 * Android. Passwords never pass through here: Kotlin hands them straight to Rust.
 */

export type QuickUnlockState = "off" | "unavailable" | "needsMasterPassword" | "ready";

/** Whether the user finished (`true`) or chose "Use master password" (`false`). */
interface Done {
  done: boolean;
}

export interface QuickUnlockStatus {
  state: QuickUnlockState;
  /** Whether the phone has a strong (Class 3) fingerprint set up. */
  biometric: boolean;
}

export function quickUnlockStatus(): Promise<QuickUnlockStatus> {
  return invoke<QuickUnlockStatus>("plugin:dlock-android|quick_unlock_status");
}

/** Shows the fingerprint prompt and unlocks the vault; false if the user cancelled. */
export async function quickUnlock(): Promise<boolean> {
  return (await invoke<Done>("plugin:dlock-android|quick_unlock")).done;
}

/** Shows the fingerprint prompt and saves the master password behind it; false if cancelled. */
export async function enableQuickUnlock(): Promise<boolean> {
  return (await invoke<Done>("plugin:dlock-android|enable_quick_unlock")).done;
}

export async function disableQuickUnlock(): Promise<void> {
  await invoke("plugin:dlock-android|disable_quick_unlock");
}

export interface AutofillStatus {
  /** DLOCK is Android's autofill service. */
  enabled: boolean;
  /** DLOCK may show the "2FA code copied" notification. */
  notifications: boolean;
}

export function autofillStatus(): Promise<AutofillStatus> {
  return invoke<AutofillStatus>("plugin:dlock-android|autofill_status");
}

/** Opens Android's autofill-service choice with DLOCK suggested. */
export async function openAutofillSettings(): Promise<void> {
  await invoke("plugin:dlock-android|open_autofill_settings");
}

/** Asks Android for notification permission (or opens DLOCK's notification settings). */
export function requestNotifications(): Promise<AutofillStatus> {
  return invoke<AutofillStatus>("plugin:dlock-android|request_notifications");
}

/** After a master-password unlock: restarts the N days, or asks for a fingerprint after a reboot. */
export async function afterMasterUnlock(): Promise<void> {
  await invoke("plugin:dlock-android|after_master_unlock");
}
