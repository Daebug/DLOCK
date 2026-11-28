# Test fixtures

**Fake data only.** Never put a real password, vault, or export in this folder.

## `keepassxc-sample.kdbx`

A vault created by KeePassXC, used by `keepassxc_fixture_round_trips` in
`crates/dlock-core/tests/roundtrip.rs` to prove DLOCK can open and re-save a KeePassXC vault
without losing data.

- Master password: `Test123!` (fake)
- Created with KeePassXC version: 2.8.0 (file header: KDBX 4.1)

### How it was made (KeePassXC GUI)

1. **Database → New Database**. Name: `DLOCK test fixture`.
2. Encryption settings → **Advanced Settings**:
   - Database format: **KDBX 4**
   - Encryption algorithm: **AES 256-bit**
   - Key derivation function: **Argon2id**
   - Transform rounds (iterations): **2**, Memory usage: **16 MiB**, Parallelism: **2**
     (cheap on purpose so tests are fast).
3. Password: `Test123!`. Save as `test-fixtures/keepassxc-sample.kdbx`.
4. New entry **Example Login**:
   - Username `test@example.com`, password `Test123!`, URL `https://example.com`
   - Notes (two lines): `First line` / `Second line Café ✓`
   - Tags: `work`, `test`
   - Advanced → Additional attributes: add `Security question` = `fake answer`, toggle **Protect**
   - Advanced → Attachments: add a small text file `hello.txt` containing `hello`
   - Tick **Expires** and pick any date
   - Save, then edit the entry again and change the password to `Test456!` (creates history)
5. New entry **Example 2FA** (username `test@example.com`), save, then right-click it →
   **TOTP → Set up TOTP…** with secret key `JBSWY3DPEHPK3PXP`, default settings.
6. New group **Wi-Fi** with an entry **TestNetwork**, password `Test123!`.
7. New entry **Delete me**, then delete it (it moves to the Recycle Bin).
8. Optional: give one entry a custom icon (Icon → custom icon → add any small PNG).
9. Save (Ctrl+S) and close the database.

## `apple-sample.csv`

A fake Apple Passwords export in the Mac layout (`Title,URL,Username,Password,Notes,OTPAuth`),
written by hand, used by `crates/dlock-core/tests/import.rs`. It covers a quoted title with a
comma, a quoted password with a comma and a `""` quote, notes spanning two lines, unicode, an
empty `OTPAuth`, a valid `otpauth://totp/` link and an unsupported `otpauth://hotp/` link. All
passwords and keys are fake (`Test123!`, `JBSWY3DPEHPK3PXP`).
