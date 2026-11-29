package io.github.daebug.dlock.android

/**
 * DLOCK's Rust code (`src-tauri/src/android_bridge.rs`), called directly from Kotlin. It works on
 * the same vault session as DLOCK's UI. Every function throws [IllegalStateException] with a
 * message that is safe to show (never a secret).
 */
internal object NativeVault {
  init {
    // The Rust library Tauri builds for DLOCK; loading it again is harmless.
    System.loadLibrary("dlock_lib")
  }

  /** Points the shared vault session at `vault.kdbx` in [dataDir], DLOCK's private folder. */
  @JvmStatic external fun init(dataDir: String)

  @JvmStatic external fun isUnlocked(): Boolean

  /**
   * Unlocks the vault with the master password as UTF-8 bytes; [password] is overwritten with
   * zeros afterwards. Slow (~1 s, Argon2): never call it on the UI thread. A wrong password throws
   * [SecurityException].
   */
  @JvmStatic external fun unlock(password: ByteArray)

  /**
   * The master password of the unlocked vault as UTF-8 bytes, for encrypting it with the Keystore
   * (fingerprint unlock). Overwrite the array with zeros right after use.
   */
  @JvmStatic external fun passwordForWrap(): ByteArray

  /** Whether fingerprint unlock is turned on in DLOCK's settings. */
  @JvmStatic external fun quickUnlockEnabled(): Boolean

  /** Days fingerprint unlock keeps working after the master password was last typed. */
  @JvmStatic external fun masterPasswordDays(): Int

  /** Autofill was used: restarts the inactivity time. */
  @JvmStatic external fun noteActivity()

  /**
   * Which form fields are the username, passwords and 2FA code: takes a JSON list of field
   * descriptions (see [AssistParser]), returns `{"username": i?, "passwords": [i], "otp": i?}`.
   */
  @JvmStatic external fun classifyFields(fieldsJson: String): String

  /** Entries for `{"package", "webDomain"}` as a JSON list of `{id, title, username, hasOtp}`. */
  @JvmStatic external fun autofillMatches(requestJson: String): String

  /** Every entry, for "Choose from DLOCK…", in the same form as [autofillMatches]. */
  @JvmStatic external fun autofillChooser(): String

  /** `{title, username, password, otp?}` of the picked entry (only for filling it). */
  @JvmStatic external fun autofillValues(id: String): String

  /** Adds the app to the entry ("Remember for this app") and saves the vault. Slow (saving). */
  @JvmStatic external fun rememberApp(id: String, packageName: String)

  /** Whether DLOCK trusts this app's web domains (it's a known browser). */
  @JvmStatic external fun isBrowser(packageName: String): Boolean

  /**
   * Passkeys for a sign-in request (WebAuthn JSON) from the browser-verified web [origin], as a JSON
   * list of `{entryId, title, username}`.
   */
  @JvmStatic external fun passkeyMatches(requestJson: String, origin: String): String

  /**
   * Creates a passkey (saves the vault; slow) and returns the registration response JSON.
   * [clientDataHash] is base64url ("" if the browser sent none).
   */
  @JvmStatic external fun passkeyRegister(
    requestJson: String,
    origin: String,
    clientDataHash: String,
    userVerified: Boolean,
  ): String

  /** Signs in with the passkey in entry [entryId]; returns the assertion response JSON. */
  @JvmStatic external fun passkeySignIn(
    entryId: String,
    requestJson: String,
    origin: String,
    clientDataHash: String,
    userVerified: Boolean,
  ): String

  /** No DLOCK screen is visible anymore: the background lock time starts. */
  @JvmStatic external fun wentToBackground()

  /** A DLOCK screen is visible again; locks first if the background time ran out meanwhile. */
  @JvmStatic external fun cameToForeground()

  /** Locks if the "lock when the screen turns off" setting is on. */
  @JvmStatic external fun screenTurnedOff()
}
