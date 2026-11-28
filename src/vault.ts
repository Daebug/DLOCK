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

/** What the UI sends to create or change an entry. */
export interface EntryInput {
  title: string;
  username: string;
  /** null keeps the current password (editing) or leaves it empty (new entry). */
  password: string | null;
  url: string;
  notes: string;
  tags: string[];
}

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

/**
 * Copies an entry's username or password to the clipboard in Rust (the password isn't sent to the
 * UI). Resolves to the number of seconds after which DLOCK clears the clipboard.
 */
export function copyField(id: string, field: "username" | "password"): Promise<number> {
  return invoke<number>("copy_field", { id, field });
}
