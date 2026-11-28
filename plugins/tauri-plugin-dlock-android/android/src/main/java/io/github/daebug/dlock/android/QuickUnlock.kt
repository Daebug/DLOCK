package io.github.daebug.dlock.android

import android.app.Activity
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.ProviderException
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Fingerprint unlock. The master password is encrypted with a key that lives in the phone's
 * secure hardware (Android Keystore) and can only be used right after a strong fingerprint check
 * (BiometricPrompt with a CryptoObject). DLOCK never sees the key; a fingerprint "success" alone
 * unlocks nothing, the key must actually decrypt the password.
 */
internal class QuickUnlock(private val context: Context) {
  sealed class Outcome {
    object Done : Outcome()
    object Cancelled : Outcome()
    class Failed(val message: String) : Outcome()
  }

  private val file = File(context.noBackupFilesDir, FILE_NAME)

  fun state(): QuickUnlockState {
    val enabled = NativeVault.quickUnlockEnabled()
    val blob = readBlob()
    val boot = bootCount()
    // A copy from an earlier boot can never be used again: remove it from the disk.
    if (blob != null && blob.bootCount != boot) deleteBlob()
    return QuickUnlockRules.state(
      enabled, biometricReady(), blob, boot, System.currentTimeMillis(), NativeVault.masterPasswordDays()
    )
  }

  /** Fingerprint → decrypt the master password → unlock the vault. Call on the main thread. */
  fun unlock(activity: Activity, done: (Outcome) -> Unit) {
    val blob = readBlob()
    if (state() != QuickUnlockState.READY || blob == null) {
      return done(Outcome.Failed("Fingerprint unlock isn't available now: use your master password."))
    }
    val cipher = try {
      decryptCipher(blob)
    } catch (e: GeneralSecurityException) {
      return done(failure(e, UNLOCK_FAILED))
    }
    prompt(activity, cipher, "Unlock DLOCK", done) { authorized ->
      val password = try {
        authorized.doFinal(blob.ciphertext)
      } catch (e: GeneralSecurityException) {
        return@prompt done(failure(e, UNLOCK_FAILED))
      }
      worker.execute {
        try {
          NativeVault.unlock(password)
          done(Outcome.Done)
        } catch (e: SecurityException) {
          // The master password was changed since this copy was made.
          deleteBlob()
          done(Outcome.Failed("Your master password has changed. Unlock with it to turn fingerprint unlock on again."))
        } catch (e: IllegalStateException) {
          done(Outcome.Failed(e.message ?: "Unlock failed."))
        } finally {
          password.fill(0)
        }
      }
    }
  }

  /** Fingerprint → encrypt the master password of the unlocked vault. Call on the main thread. */
  fun arm(activity: Activity, done: (Outcome) -> Unit) {
    if (!biometricReady() || bootCount() < 0) {
      return done(Outcome.Failed("Set up a fingerprint in Android's settings first."))
    }
    val cipher = try {
      encryptCipher()
    } catch (e: GeneralSecurityException) {
      return done(failure(e, ARM_FAILED))
    }
    prompt(activity, cipher, "Turn on fingerprint unlock", done) { authorized ->
      try {
        val password = NativeVault.passwordForWrap()
        try {
          val ciphertext = authorized.doFinal(password)
          writeBlob(QuickUnlockBlob(bootCount(), System.currentTimeMillis(), authorized.iv, ciphertext))
          done(Outcome.Done)
        } finally {
          password.fill(0)
        }
      } catch (e: GeneralSecurityException) {
        done(failure(e, ARM_FAILED))
      } catch (e: IllegalStateException) {
        done(Outcome.Failed(e.message ?: ARM_FAILED))
      } catch (e: IOException) {
        done(Outcome.Failed("Couldn't save fingerprint unlock."))
      }
    }
  }

  /**
   * After the master password was typed: restarts the N-day period, or, if the copy is gone
   * (reboot, changed fingerprints), asks for a fingerprint to make a new one.
   */
  fun afterMasterUnlock(activity: Activity, done: (Outcome) -> Unit) {
    if (!NativeVault.quickUnlockEnabled()) return done(Outcome.Done)
    val blob = readBlob()
    if (blob != null && blob.bootCount == bootCount() && canStillDecrypt(blob)) {
      return try {
        writeBlob(blob.withLastMasterUnlock(System.currentTimeMillis()))
        done(Outcome.Done)
      } catch (e: IOException) {
        done(Outcome.Failed("Couldn't save fingerprint unlock."))
      }
    }
    if (state() == QuickUnlockState.UNAVAILABLE) return done(Outcome.Done)
    arm(activity, done)
  }

  /** Forgets the encrypted copy and the Keystore key. */
  fun disable() {
    deleteBlob()
    deleteKey()
  }

  private fun deleteKey() {
    try {
      keyStore().deleteEntry(KEY_ALIAS)
    } catch (e: GeneralSecurityException) {
      Log.e(TAG, "couldn't delete the fingerprint unlock key")
    }
  }

  /**
   * Logs a Keystore error with its causes (Android's messages hold error codes, never keys or
   * the password), so a phone-specific refusal can be diagnosed from logcat.
   */
  private fun logKeystoreError(what: String, e: Throwable) {
    val chain = generateSequence(e) { it.cause }.take(4)
      .joinToString(" <- ") { "${it.javaClass.simpleName}: ${it.message}" }
    Log.e(TAG, "$what: $chain")
  }

  fun biometricReady(): Boolean =
    context.getSystemService(BiometricManager::class.java)
      ?.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

  private fun prompt(
    activity: Activity,
    cipher: Cipher,
    title: String,
    done: (Outcome) -> Unit,
    onAuthorized: (Cipher) -> Unit,
  ) {
    // The prompt may report the end more than once (e.g. button and error); act on the first.
    val finished = AtomicBoolean(false)
    fun finish(action: () -> Unit) {
      if (finished.compareAndSet(false, true)) action()
    }
    val prompt = BiometricPrompt.Builder(activity)
      .setTitle(title)
      .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
      .setNegativeButton("Use master password", activity.mainExecutor) { _, _ ->
        finish { done(Outcome.Cancelled) }
      }
      .build()
    prompt.authenticate(
      BiometricPrompt.CryptoObject(cipher),
      CancellationSignal(),
      activity.mainExecutor,
      object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          finish {
            val authorized = result.cryptoObject?.cipher
            if (authorized == null) done(Outcome.Failed("Fingerprint unlock failed.")) else onAuthorized(authorized)
          }
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
          finish {
            when (errorCode) {
              BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED,
              BiometricPrompt.BIOMETRIC_ERROR_CANCELED -> done(Outcome.Cancelled)
              // Android's own text, e.g. "Too many attempts".
              else -> done(Outcome.Failed(errString.toString()))
            }
          }
        }
      },
    )
  }

  /**
   * Turns Keystore problems into a message ([otherwise] for unexpected ones, which are logged);
   * a key or copy that can't work anymore is removed.
   */
  private fun failure(e: GeneralSecurityException, otherwise: String): Outcome.Failed = when (e) {
    is KeyPermanentlyInvalidatedException -> {
      disable()
      Outcome.Failed("Your fingerprints changed. Unlock with your master password to turn fingerprint unlock on again.")
    }
    is AEADBadTagException -> {
      deleteBlob()
      Outcome.Failed("Fingerprint unlock data was damaged. Unlock with your master password.")
    }
    else -> {
      logKeystoreError("fingerprint unlock failed", e)
      // A key this phone refuses to use can't decrypt the copy either: start over after the next
      // master-password unlock.
      if (e is InvalidKeyException) disable()
      Outcome.Failed(otherwise)
    }
  }

  /** A cipher ready to decrypt [blob] once a fingerprint authorizes it. */
  private fun decryptCipher(blob: QuickUnlockBlob): Cipher = Cipher.getInstance(TRANSFORMATION).apply {
    init(Cipher.DECRYPT_MODE, existingKey() ?: throw KeyPermanentlyInvalidatedException(), GCMParameterSpec(128, blob.iv))
  }

  /**
   * A cipher ready to encrypt once a fingerprint authorizes it. Uses the existing key if this phone
   * still accepts it, otherwise makes a new one (see [KeyKind]); the old encrypted copy is
   * replaced when the new one is saved.
   */
  private fun encryptCipher(): Cipher {
    existingKey()?.let { key ->
      try {
        return encryptCipherWith(key)
      } catch (e: InvalidKeyException) {
        // Fingerprints changed, or the phone refuses the key: start over with a new one.
        logKeystoreError("existing fingerprint unlock key can't be used", e)
        deleteKey()
      }
    }
    var lastError: GeneralSecurityException? = null
    for (kind in KeyKind.entries) {
      try {
        val cipher = encryptCipherWith(generateKey(kind))
        Log.i(TAG, "fingerprint unlock key kind: ${kind.name}")
        return cipher
      } catch (e: StrongBoxUnavailableException) {
        // No StrongBox chip: try the next kind.
      } catch (e: GeneralSecurityException) {
        logKeystoreError("fingerprint unlock key kind ${kind.name} unusable", e)
        deleteKey()
        lastError = e
      } catch (e: ProviderException) {
        logKeystoreError("fingerprint unlock key kind ${kind.name} couldn't be made", e)
        deleteKey()
        lastError = GeneralSecurityException(e)
      }
    }
    throw lastError ?: GeneralSecurityException("no usable key")
  }

  private fun encryptCipherWith(key: SecretKey): Cipher =
    Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }

  /**
   * Whether the key still works for [blob]. Preparing the cipher needs no fingerprint, but fails
   * if fingerprints were added or removed since; then the copy and key are removed.
   */
  private fun canStillDecrypt(blob: QuickUnlockBlob): Boolean = try {
    decryptCipher(blob)
    true
  } catch (e: KeyPermanentlyInvalidatedException) {
    disable()
    false
  } catch (e: GeneralSecurityException) {
    false
  }

  private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

  private fun existingKey(): SecretKey? = try {
    keyStore().getKey(KEY_ALIAS, null) as SecretKey?
  } catch (e: GeneralSecurityException) {
    null
  }

  /**
   * Ways to make the key, strictest first. Every kind is AES-256 in the phone's secure hardware
   * and needs a strong fingerprint for every single use; some phones refuse a key in StrongBox (a
   * separate security chip) or with the extra "only while the phone is unlocked" rule, so DLOCK
   * falls back to the next kind that the phone actually accepts.
   */
  private enum class KeyKind(val strongBox: Boolean, val unlockedDeviceRequired: Boolean) {
    STRONGBOX(strongBox = true, unlockedDeviceRequired = true),
    SECURE_HARDWARE(strongBox = false, unlockedDeviceRequired = true),
    SECURE_HARDWARE_BASIC(strongBox = false, unlockedDeviceRequired = false),
  }

  private fun generateKey(kind: KeyKind): SecretKey {
    val spec = KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .setUserAuthenticationRequired(true)
      .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
      .setInvalidatedByBiometricEnrollment(true)
      .setUnlockedDeviceRequired(kind.unlockedDeviceRequired)
      .setIsStrongBoxBacked(kind.strongBox)
      .build()
    return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).run {
      init(spec)
      generateKey()
    }
  }

  private fun bootCount(): Int = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)

  private fun readBlob(): QuickUnlockBlob? = try {
    if (file.exists()) QuickUnlockBlob.decode(file.readBytes()) else null
  } catch (e: IOException) {
    null
  }

  /** Written to a temporary file first, then renamed, so a crash never leaves half a file. */
  private fun writeBlob(blob: QuickUnlockBlob) {
    val temp = File(file.parentFile, "$FILE_NAME.tmp")
    temp.writeBytes(blob.encode())
    if (!temp.renameTo(file)) throw IOException("rename failed")
  }

  private fun deleteBlob() {
    file.delete()
  }

  private companion object {
    const val TAG = "DLOCK"
    const val FILE_NAME = "quick-unlock.bin"
    const val KEY_ALIAS = "dlock-quick-unlock"
    const val KEYSTORE = "AndroidKeyStore"
    const val TRANSFORMATION = "AES/GCM/NoPadding"
    const val ARM_FAILED = "Couldn't turn on fingerprint unlock on this phone."
    const val UNLOCK_FAILED = "Fingerprint unlock failed. Unlock with your master password."

    /** Unlocking runs Argon2 (~1 s): never on the main thread. */
    val worker = Executors.newSingleThreadExecutor()
  }
}
