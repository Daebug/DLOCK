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