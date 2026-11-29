import { useEffect, useState } from "react";
import { Device, listDevices } from "./sync";
import { getVaultStatus } from "./vault";

interface EmergencySheetProps {
  onClose: () => void;
}

/**
 * Windows: a printable page explaining how to get the vault back if a device is lost. It holds
 * instructions, device names and file locations only, never a password or entry.
 */
export function EmergencySheet({ onClose }: EmergencySheetProps) {
  const [vaultPath, setVaultPath] = useState<string | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getVaultStatus().then((status) => setVaultPath(status.path), (err) => setError(String(err)));
    listDevices().then((status) => setDevices(status.devices), (err) => setError(String(err)));
  }, []);

  const backupExample = vaultPath?.replace(/vault\.kdbx$/, "vault.1.bak.kdbx");
  return (
    <div className="entry-details emergency-sheet">
      <div className="form-buttons no-print">
        <button type="button" className="link-button" onClick={onClose}>
          ‹ Settings
        </button>
        <button type="button" className="primary-button" onClick={() => window.print()}>
          Print
        </button>
      </div>

      <h2>DLOCK emergency sheet</h2>
      <p>Printed {new Date().toLocaleDateString()}. Keep it with your backup drive.</p>
      <p>
        <strong>This sheet contains no passwords.</strong> Keep your master password somewhere safe and separate: without
        it nobody, including you, can open the vault.
      </p>

      <h3>What DLOCK is</h3>
      <p>
        DLOCK keeps your passwords and 2FA codes in one encrypted KeePass file (KDBX 4) on each device. Devices sync only
        over your home Wi-Fi; nothing is stored online.
      </p>

      <h3>Devices</h3>
      <ul>
        <li>This laptop (it syncs with the phones)</li>
        {devices.map((device) => (
          <li key={device.id}>
            {device.name}
            {device.lastSync !== null && ` (last synced ${new Date(device.lastSync * 1000).toLocaleDateString()})`}
          </li>
        ))}
      </ul>

      <h3>Where the vault is</h3>
      <ul>
        <li>On this laptop: {vaultPath ?? "…"}</li>
        <li>Automatic backups next to it: {backupExample ?? "…"} (1 = newest, up to 10)</li>
        <li>On each phone: inside DLOCK (it can't be copied off the phone; sync it instead).</li>
        <li>On your backup drive: DLOCK-backup-YYYY-MM-DD.kdbx (Settings → Backup → Back up to a drive).</li>
      </ul>

      <h3>Open the vault without DLOCK</h3>
      <p>
        Any KeePass app opens it with the master password: KeePassXC on Windows/Mac/Linux, KeePassDX on Android. 2FA codes
        are in each entry's "otp" field and KeePassXC shows them.
      </p>

      <h3>If you lose or replace a phone</h3>
      <ol>
        <li>On the laptop: Settings → Devices → Remove the lost phone.</li>
        <li>On the new phone: install DLOCK and choose "Get my vault from the laptop".</li>
        <li>On the laptop: Settings → Devices → Add a device, scan the code with the phone, check both show the same 6 digits.</li>
        <li>Unlock the phone with the master password.</li>
      </ol>

      <h3>If you lose the laptop</h3>
      <ol>
        <li>On the new laptop: install DLOCK and choose "Receive my vault from a phone" (it shows a pairing code).</li>
        <li>On a phone: Settings → Sync → Pair again, scan the code, check the 6 digits, then Send my vault to this laptop.</li>
        <li>
          No phone left? Install DLOCK, close it, copy the newest DLOCK-backup file from the backup drive to the vault
          location above and rename it to vault.kdbx, then open DLOCK and unlock with the master password (or open the
          backup with KeePassXC).
        </li>
      </ol>

      {error && <p className="code-error no-print">{error}</p>}
    </div>
  );
}
