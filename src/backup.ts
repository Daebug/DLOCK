import { invoke } from "@tauri-apps/api/core";

/**
 * Windows: saves a checked copy of the encrypted vault where the user picks (USB stick, external
 * drive). Returns where, or null if the dialog was closed.
 */
export function backupToDrive(): Promise<string | null> {
  return invoke<string | null>("backup_to_drive", { today: localDate(new Date()) });
}

/** The local date as YYYY-MM-DD (for the backup's file name). */
export function localDate(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}
