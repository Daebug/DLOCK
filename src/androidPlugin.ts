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
/** Whether this phone can use DLOCK's passkeys (Android 14+). */
export async function passkeysSupported(): Promise<boolean> {
  const { supported } = await invoke<{ supported: boolean }>("plugin:dlock-android|passkey_status");
  return supported;
}

/** Opens Android's "Passwords, passkeys & accounts", where DLOCK is turned on for passkeys. */
export async function openPasskeySettings(): Promise<void> {
  await invoke("plugin:dlock-android|open_passkey_settings");
}

export async function openAutofillSettings(): Promise<void> {
  await invoke("plugin:dlock-android|open_autofill_settings");
}

/** Asks Android for notification permission (or opens DLOCK's notification settings). */
export function requestNotifications(): Promise<AutofillStatus> {
  return invoke<AutofillStatus>("plugin:dlock-android|request_notifications");
}

/**
 * Android 17+: asks once for permission to reach devices on the local network (Wi-Fi sync); older
 * Android versions allow it without asking. Throws if the user said no.
 */
export async function ensureLocalNetwork(): Promise<void> {
  const { granted } = await invoke<{ granted: boolean }>("plugin:dlock-android|request_local_network");
  if (!granted) {
    throw new Error(
      "DLOCK may not reach devices on your Wi-Fi. Allow it in Android Settings → Apps → DLOCK → Permissions → Nearby devices.",
    );
  }
}
