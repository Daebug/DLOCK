import { invoke } from "@tauri-apps/api/core";

/**
 * DLOCK's Android plugin (Kotlin, `plugins/tauri-plugin-dlock-android`): autofill. Only call these
 * on Android. Fingerprint unlock is in `quickUnlock.ts`.
 */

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
