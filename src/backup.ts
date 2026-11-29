import { invoke } from "@tauri-apps/api/core";

/**
 * Windows: saves a checked copy of the encrypted vault where the user picks (USB stick, external
 * drive). Returns where, or null if the dialog was closed.
 */
export function backupToDrive(): Promise<string | null> {
  return invoke<string | null>("backup_to_drive", { today: localDate(new Date()) });
}

/** What a CSV export wrote. */
export interface ExportedCsv {
  path: string;
  entries: number;
}

/** The word typed to confirm a plain CSV export. */
export const EXPORT_CONFIRM_WORD = "EXPORT";

/**
 * Windows: writes every entry to an unencrypted CSV picked in a save dialog (written in Rust; the
 * contents never reach the UI). Needs the master password again; null if the dialog was closed.
 */
export function exportCsv(password: string): Promise<ExportedCsv | null> {
  return invoke<ExportedCsv | null>("export_csv", { password, today: localDate(new Date()) });
}

/** The local date as YYYY-MM-DD (for the backup's file name). */
export function localDate(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}
