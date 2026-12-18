# DLOCK

A free, local-first password manager and authenticator for Windows and Android, inspired by
Apple's Passwords app. Your vault is a standard **KeePass KDBX 4** file: it never goes to a cloud,
syncs only over your own Wi-Fi, and always opens in KeePassXC or KeePassDX if you ever stop using
DLOCK.

Built with Tauri 2 (one codebase for Windows and Android), React + TypeScript, Rust and Kotlin.

## Features

- **Vault**: passwords, websites, Android apps, notes, tags, Wi-Fi networks; search, sort and a
  Recently Deleted section (the KeePass recycle bin, purged after 30 days).
- **Authenticator**: TOTP codes (RFC 6238; SHA-1/256/512, 6–8 digits, any period) with a live
  countdown. Add by camera QR scan (Android), a QR screenshot (Windows) or a typed setup key.
- **Password generator**: random passwords or memorable passphrases from the OS's secure random
  source, with a bundled word list.
- **Autofill**:
  - Android: an `AutofillService` for apps and browsers, including 2FA codes.
  - Chrome and Brave on Windows: a Manifest V3 extension talking to the app through a native
    messaging host.
  - Desktop apps: auto-type with a global hotkey.
- **Passkeys** on Android 14+ as a Credential Manager provider (ES256), stored in KeePassXC's
  format.
- **Security audit**: weak (zxcvbn) and reused passwords, accounts missing 2FA, and an opt-in
  breach check against Have I Been Pwned's k-anonymity range API.
- **Local Wi-Fi sync** between the laptop and any number of phones. Pairing is by QR code plus a
  typed code. The merge never drops an entry's 2FA.
- **Sharing**: send selected entries once to another device over Wi-Fi, as a separate vault with
  its own password.
- **Import** from Apple Passwords CSV (adds only, never changes existing entries). **Export** to an
  encrypted backup on a USB drive, or a plain CSV behind a strong warning.

## Security design

- **Zero-knowledge, no network by default**: no cloud, accounts, telemetry or analytics. The only
  optional request is the breach check, which sends the first 5 hex characters of a SHA-1 hash.
- **Vault**: KDBX 4 with Argon2id (256 MiB, 2 iterations, parallelism 4), tuned for about 0.5–1 s
  unlock on a phone.
  - Saves go to a temporary file first. It is re-opened and verified, then atomically swapped in,
    with backups kept.
- **Secrets stay in Rust**: the master password goes straight from the UI to Rust. The UI receives
  only the fields it shows, and passwords are revealed on demand. Keys and decrypted data are wiped
  on lock (`zeroize` / `secrecy`).
- **Quick unlock**:
  - Android: the master password is encrypted by an Android Keystore key that needs a strong
    biometric for every use (BiometricPrompt with a CryptoObject, not a yes/no check).
  - Windows: a Windows Hello key (TPM-backed when present) signs a challenge, and the signature
    derives the key. The master password is still required after every restart.
- **Sync and sharing**: Noise protocol (`snow`) over TCP: `IK` for sync, `IKpsk1` for pairing,
  `NNpsk0` for one-time shares. Only the encrypted vault travels.
- **Browser bridge**:
  - The native messaging host accepts only this extension's ID.
  - It talks to the app over a named pipe owned by the current Windows user.
  - Each browser profile must be approved in the app.
  - Pages get only the entries that match them.
- **Hardening**: auto-lock (idle, screen lock, background) and a clipboard that clears itself.
  Clips are marked sensitive on Android 13+ and kept out of the Windows clipboard history.
  - `FLAG_SECURE` blocks screenshots on Android.
  - Tauri runs with a strict CSP and minimal capabilities.
- **No custom crypto**: only maintained libraries (`keepass`, `snow`, `p256`, `ring`/`rustls`,
  Android Keystore, Windows Hello).

> DLOCK is a personal project. It has had its own security review but no independent audit, so
> keep a KeePassXC-readable backup of anything important.

## Tech stack

| Part | Technology |
|---|---|
| App shell (Windows + Android) | Tauri 2 |
| UI | React 19, TypeScript, Vite |
| Core logic | Rust crate `dlock-core` (vault, TOTP, import, merge, sync, sharing, passkeys) |
| Android parts | Kotlin Tauri plugin (autofill, Keystore, biometrics, passkeys), JNI to Rust |
| Browser extension | TypeScript, Manifest V3 (Chrome, Brave) |
| Native messaging host | Small Rust binary |

## Repository layout

```
src/                              React UI
src-tauri/                        Tauri app (Rust commands, capabilities, Android project in gen/)
crates/dlock-core/                Core logic, fully unit-tested
plugins/tauri-plugin-dlock-android/  Kotlin: autofill, Keystore, passkeys, clipboard
native-host/                      Native messaging host for the browser extension (Windows)
extension/                        MV3 browser extension
test-fixtures/                    Fake vaults and CSVs only
```

## Build and run

Needs Node.js, Rust 1.90+, and for Android the Android SDK + NDK (see Tauri's prerequisites).

```
npm install
npm run tauri dev                 # Windows desktop app
npm run tauri android dev         # Android, on a USB-connected phone
npm run tauri build               # Windows installers (MSI + NSIS)
npm run build:extension           # then load extension/ unpacked in Chrome or Brave
powershell -ExecutionPolicy Bypass -File .\native-host\install.ps1   # register the native host
```

Release APKs are signed only when `src-tauri/gen/android/keystore.properties` points to your own
keystore. That file is git-ignored.

## Tests

```
cargo test --workspace            # Rust: RFC 6238 vectors, KDBX round-trips (incl. a KeePassXC
                                  # file), merge and import cases, sync, sharing, passkeys
npx vitest run                    # TypeScript: UI logic and extension rules
cargo clippy --workspace --all-targets
```

## License

[MIT](LICENSE)
