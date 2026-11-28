import { invoke } from "@tauri-apps/api/core";

/** What the UI knows about the vault; never contains vault contents. */
export interface VaultStatus {
  exists: boolean;
  unlocked: boolean;
  path: string;
}

export function getVaultStatus(): Promise<VaultStatus> {
  return invoke<VaultStatus>("vault_status");
}

export function createVault(password: string): Promise<void> {
  return invoke("create_vault", { password });
}

export function unlockVault(password: string): Promise<void> {
  return invoke("unlock_vault", { password });
}

export function lockVault(): Promise<void> {
  return invoke("lock_vault");
}

/** One row of the entry list. */
export interface EntrySummary {
  id: string;
  title: string;
  username: string;
  url: string;
  tags: string[];
  /** Unix time in milliseconds, or null if the vault doesn't record it. */
  created: number | null;
  modified: number | null;
  /** Whether the entry has 2FA (shown in the Codes view). */
  hasOtp: boolean;
}

/** An entry's 2FA settings. The secret key never reaches the UI. */
export interface OtpInfo {
  issuer: string;
  account: string;
  algorithm: "SHA1" | "SHA256" | "SHA512";
  digits: number;
  period: number;
}

/** A 2FA code and when the next one starts (Unix seconds). */
export interface OtpCode {
  code: string;
  period: number;
  validUntil: number;
}

/** One row of the Codes view: the code, or why the entry's 2FA can't be read. */
export interface OtpCodeRow {
  id: string;
  code: OtpCode | null;
  error: string | null;
}

/** An entry's details; the password is fetched separately with `revealPassword`. */
export interface EntryDetails {
  id: string;
  title: string;
  username: string;
  url: string;
  notes: string;
  tags: string[];
  hasPassword: boolean;
  /** The entry's 2FA, or null if it has none or it can't be read (then `otpError` says why). */
  otp: OtpInfo | null;
  otpError: string | null;
}

/** Entries outside the Recycle Bin, unsorted. */
export function listEntries(): Promise<EntrySummary[]> {
  return invoke<EntrySummary[]>("list_entries");
}

export function getEntry(id: string): Promise<EntryDetails> {
  return invoke<EntryDetails>("get_entry", { id });
}

/** Only call when the user asks to see the password; don't keep the result longer than shown. */
export function revealPassword(id: string): Promise<string> {
  return invoke<string>("reveal_password", { id });
}

export function getOtpCode(id: string): Promise<OtpCode> {
  return invoke<OtpCode>("get_otp_code", { id });
}

/** Current codes for every entry with 2FA outside Recently Deleted. */
export function listOtpCodes(): Promise<OtpCodeRow[]> {
  return invoke<OtpCodeRow[]>("list_otp_codes");
}

/**
 * Reads the 2FA link from a QR-code picture or camera frame (PNG or JPEG as base64 text), decoded
 * in Rust; null when it shows no QR code. The link holds the secret: keep it only in the entry
 * form until it's saved.
 */
export function decodeQrImage(picture: string): Promise<string | null> {
  return invoke<string | null>("decode_qr_image", { picture });
}

/** What the UI sends to create or change an entry. */
export interface EntryInput {
  title: string;
  username: string;
  /** null keeps the current password (editing) or leaves it empty (new entry). */
  password: string | null;
  url: string;
  notes: string;
  tags: string[];
  otp: OtpChange;
}

/**
 * What to do with an entry's 2FA. A typed setup key gets the standard settings (6 digits, 30 s,
 * SHA1) and the entry's title and username as names; a link keeps its own. Rust checks both.
 */
export type OtpChange =
  | { kind: "keep" }
  | { kind: "remove" }
  | { kind: "setupKey"; key: string }
  | { kind: "link"; link: string };

/** Adds an entry and saves the vault; resolves to the new entry's id. */
export function createEntry(entry: EntryInput): Promise<string> {
  return invoke<string>("create_entry", { entry });
}

export function updateEntry(id: string, entry: EntryInput): Promise<void> {
  return invoke("update_entry", { id, entry });
}

/** Moves the entry to the Recycle Bin ("Recently Deleted") and saves the vault. */
export function deleteEntry(id: string): Promise<void> {
  return invoke("delete_entry", { id });
}

/** Options for the password generator (checked again in Rust). */
export type GeneratorOptions =
  | { kind: "random"; length: number; digits: boolean; symbols: boolean }
  | { kind: "passphrase"; words: number; separator: string; capitalize: boolean };

/** A new random password or passphrase from the OS random source. */
export function generatePassword(options: GeneratorOptions): Promise<string> {
  return invoke<string>("generate_password", { options });
}

export type CopyableField = "username" | "password" | "otp";

/**
 * Copies an entry's username, password or current 2FA code to the clipboard in Rust (the password
 * isn't sent to the UI). Resolves to the number of seconds after which DLOCK clears the clipboard.
 */
export function copyField(id: string, field: CopyableField): Promise<number> {
  return invoke<number>("copy_field", { id, field });
}
