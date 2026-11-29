import { invoke } from "@tauri-apps/api/core";
import { listen, UnlistenFn } from "@tauri-apps/api/event";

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
  /** Whether the entry is a Wi-Fi network (in the vault's top-level "Wi-Fi" group). */
  wifi: boolean;
}

/** One entry in Recently Deleted. */
export interface DeletedRow {
  id: string;
  title: string;
  username: string;
  url: string;
  /** When it was deleted: Unix time in milliseconds, or null if the vault doesn't record it. */
  deleted: number | null;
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
  /** The entry's passkey (site and account only), if it has one. */
  passkey: PasskeyInfo | null;
}

export interface PasskeyInfo {
  site: string;
  username: string;
  /** DLOCK can sign in with it (ES256); other kinds work in KeePassXC only. */
  usable: boolean;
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
/** Which QR code to look for: a 2FA link, the laptop's pairing code, or another DLOCK's sharing code. */
export type QrKind = "otp" | "pairing" | "share";

export function decodeQrImage(picture: string, kind: QrKind = "otp"): Promise<string | null> {
  return invoke<string | null>("decode_qr_image", { picture, kind });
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

/** Adds an entry (with `wifi`, a Wi-Fi network) and saves the vault; resolves to the new entry's id. */
export function createEntry(entry: EntryInput, wifi = false): Promise<string> {
  return invoke<string>("create_entry", { entry, wifi });
}

/** What the security audit found for one entry (entries without findings aren't listed). */
export interface AuditRow {
  id: string;
  weak: boolean;
  /** How many other logins use the same password (0 = not reused). */
  reusedWith: number;
  /** A login with a website and no 2FA. */
  missingOtp: boolean;
}

/** The local security audit; never returns passwords. */
export function securityAudit(): Promise<AuditRow[]> {
  return invoke<AuditRow[]>("security_audit");
}

/** A password found in known data breaches. */
export interface LeakRow {
  id: string;
  /** How often it appears in the breach data. */
  count: number;
}

/**
 * Checks every password with Have I Been Pwned (only the first 5 characters of each password's
 * SHA-1 are sent, from Rust). Refused unless the setting is on.
 */
export function checkLeakedPasswords(): Promise<LeakRow[]> {
  return invoke<LeakRow[]>("check_leaked_passwords");
}

/** The last leak check's results still in use, or null if none ran since unlocking. */
export function leakedPasswords(): Promise<LeakRow[] | null> {
  return invoke<LeakRow[] | null>("leaked_passwords");
}

/** Entries in Recently Deleted, unsorted. */
export function listDeleted(): Promise<DeletedRow[]> {
  return invoke<DeletedRow[]>("list_deleted");
}

/** Moves an entry out of Recently Deleted, back to where it was. */
export function restoreEntry(id: string): Promise<void> {
  return invoke("restore_entry", { id });
}

/** Deletes an entry in Recently Deleted for good (on the other devices too, at the next sync). */
export function purgeEntry(id: string): Promise<void> {
  return invoke("purge_entry", { id });
}

/** Deletes everything in Recently Deleted for good; resolves to how many entries. */
export function emptyRecentlyDeleted(): Promise<number> {
  return invoke<number>("empty_recently_deleted");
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

/** The DLOCK field a CSV column goes into. */
export type ImportField = "title" | "url" | "username" | "password" | "notes" | "otp" | "ignore";

/** One CSV column in the import preview. */
export interface ImportColumn {
  header: string;
  field: ImportField;
  /** Whether DLOCK knows the header name (unknown columns start as "ignore"). */
  recognized: boolean;
}

/** What happens to a CSV row: imported (new or similar to an entry) or skipped. */
export type ImportRowStatus = "new" | "duplicate" | "similar" | "empty";

/** One CSV row in the preview; never contains the password, notes or 2FA secret. */
export interface ImportPreviewRow {
  line: number;
  title: string;
  username: string;
  url: string;
  hasPassword: boolean;
  hasNotes: boolean;
  hasOtp: boolean;
  /** Why the row's 2FA can't be read (it's then imported without 2FA). */
  otpError: string | null;
  status: ImportRowStatus;
}

export interface ImportPreview {
  columns: ImportColumn[];
  /** Why the column choices can't be imported yet; `rows` is empty then. */
  problem: string | null;
  rows: ImportPreviewRow[];
}

export interface ChosenImportFile {
  fileName: string;
  preview: ImportPreview;
}

/** An imported entry the result points out. */
export interface ImportedEntry {
  id: string;
  line: number;
  title: string;
  otpError: string | null;
}

export interface ImportResult {
  imported: number;
  withOtp: number;
  duplicates: number;
  empty: number;
  /** Imported without 2FA because their 2FA column couldn't be read. */
  unreadableOtp: ImportedEntry[];
  /** Same website and username as another entry, but a different password or 2FA. */
  similar: ImportedEntry[];
}

/**
 * Opens the system file dialog; Rust reads the chosen CSV (its contents never reach the UI) and
 * returns the preview. Resolves to null if the dialog was closed.
 */
export function chooseImportFile(): Promise<ChosenImportFile | null> {
  return invoke<ChosenImportFile | null>("choose_import_file");
}

/** The preview again with the user's column choices (one field per column). */
export function previewImport(mapping: ImportField[]): Promise<ImportPreview> {
  return invoke<ImportPreview>("preview_import", { mapping });
}

/** Imports the chosen CSV with these column choices and saves the vault once. */
export function runImport(mapping: ImportField[]): Promise<ImportResult> {
  return invoke<ImportResult>("run_import", { mapping });
}

/** Forgets the chosen CSV without importing. */
export function cancelImport(): Promise<void> {
  return invoke("cancel_import");
}

/** An imported CSV that still exists (it holds passwords unencrypted). */
export interface LeftoverCsv {
  path: string;
  /** In a OneDrive folder, so a copy may also be in the cloud. */
  inOneDrive: boolean;
}

/** The last imported CSV if it's still there; works while locked. */
export function importLeftover(): Promise<LeftoverCsv | null> {
  return invoke<LeftoverCsv | null>("import_leftover");
}

/** Overwrites the last imported CSV with zeros and deletes it (only that file; no path is sent). */
export function deleteImportFile(): Promise<void> {
  return invoke("delete_import_file");
}

/** Per-device settings (not stored in the vault). */
export interface Settings {
  idleLockMinutes: number;
  backgroundLockSeconds: number;
  lockOnScreenOff: boolean;
  /** Fingerprint unlock is turned on (Android). */
  quickUnlock: boolean;
  /** Days fingerprint unlock works after the master password was last typed. */
  masterPasswordDays: number;
  /** Days entries stay in Recently Deleted before they are deleted for good (0 = never). */
  recentlyDeletedDays: number;
  /** The online leak check (Have I Been Pwned) may be used; off by default. */
  breachCheck: boolean;
}

export function getSettings(): Promise<Settings> {
  return invoke<Settings>("get_settings");
}

export function saveSettings(settings: Settings): Promise<void> {
  return invoke("save_settings", { settings });
}

/** Restarts the vault's inactivity time (called, throttled, on taps and key presses). */
export function noteActivity(): Promise<void> {
  return invoke("note_activity");
}

/** Calls `handler` whenever the vault gets locked (auto-lock, Lock, screen off). */
export function onVaultLocked(handler: () => void): Promise<UnlistenFn> {
  return listen("vault-locked", handler);
}
