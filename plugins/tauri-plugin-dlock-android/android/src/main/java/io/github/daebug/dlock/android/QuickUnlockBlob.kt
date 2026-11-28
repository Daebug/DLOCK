package io.github.daebug.dlock.android

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException

/**
 * The file that makes fingerprint unlock work: the master password encrypted by the Keystore key
 * (only the phone's secure hardware can decrypt it, after a fingerprint), plus when and in which
 * boot it was last confirmed with the master password. No Android types, so it is unit-tested.
 */
internal class QuickUnlockBlob(
  val bootCount: Int,
  val lastMasterUnlockMillis: Long,
  val iv: ByteArray,
  val ciphertext: ByteArray,
) {
  fun encode(): ByteArray {
    val bytes = ByteArrayOutputStream()
    DataOutputStream(bytes).use { out ->
      out.write(MAGIC)
      out.writeByte(VERSION)
      out.writeInt(bootCount)
      out.writeLong(lastMasterUnlockMillis)
      out.writeByte(iv.size)
      out.write(iv)
      out.writeInt(ciphertext.size)
      out.write(ciphertext)
    }
    return bytes.toByteArray()
  }

  fun withLastMasterUnlock(millis: Long) = QuickUnlockBlob(bootCount, millis, iv, ciphertext)

  companion object {
    private val MAGIC = "DLQU".toByteArray(Charsets.US_ASCII)
    private const val VERSION = 1
    private const val GCM_IV_SIZE = 12
    /** A master password of up to a few thousand characters, plus the GCM tag. */
    private const val MAX_CIPHERTEXT_SIZE = 16 * 1024

    /** The blob in [bytes], or null if the file isn't a valid DLOCK blob. */
    fun decode(bytes: ByteArray): QuickUnlockBlob? = try {
      DataInputStream(ByteArrayInputStream(bytes)).use { input ->
        val magic = ByteArray(MAGIC.size).also { input.readFully(it) }
        if (!magic.contentEquals(MAGIC) || input.readUnsignedByte() != VERSION) return null
        val bootCount = input.readInt()
        val lastMasterUnlock = input.readLong()
        if (input.readUnsignedByte() != GCM_IV_SIZE) return null
        val iv = ByteArray(GCM_IV_SIZE).also { input.readFully(it) }
        val size = input.readInt()
        if (size !in 1..MAX_CIPHERTEXT_SIZE) return null
        val ciphertext = ByteArray(size).also { input.readFully(it) }
        if (input.read() != -1) return null
        QuickUnlockBlob(bootCount, lastMasterUnlock, iv, ciphertext)
      }
    } catch (e: IOException) {
      null
    }
  }
}

internal enum class QuickUnlockState(val jsName: String) {
  /** Turned off in Settings. */
  OFF("off"),
  /** Turned on, but the phone has no strong fingerprint set up (or can't tell reboots apart). */
  UNAVAILABLE("unavailable"),
  /** Turned on; the master password is needed first (after a reboot, N days, or a change). */
  NEEDS_MASTER_PASSWORD("needsMasterPassword"),
  /** A fingerprint unlocks the vault now. */
  READY("ready"),
}

internal object QuickUnlockRules {
  private const val DAY_MILLIS = 24L * 60 * 60 * 1000

  /**
   * Whether the blob may be used now: written in this boot, and the master password was used
   * less than [maxDays] ago. A time in the future (clock set back) doesn't count as recent.
   */
  fun isUsable(blob: QuickUnlockBlob, bootCount: Int, nowMillis: Long, maxDays: Int): Boolean =
    blob.bootCount == bootCount &&
      nowMillis >= blob.lastMasterUnlockMillis &&
      nowMillis - blob.lastMasterUnlockMillis < maxDays * DAY_MILLIS

  /** [bootCount] is -1 when the phone doesn't report it. */
  fun state(
    enabled: Boolean,
    biometricReady: Boolean,
    blob: QuickUnlockBlob?,
    bootCount: Int,
    nowMillis: Long,
    maxDays: Int,
  ): QuickUnlockState = when {
    !enabled -> QuickUnlockState.OFF
    !biometricReady || bootCount < 0 -> QuickUnlockState.UNAVAILABLE
    blob != null && isUsable(blob, bootCount, nowMillis, maxDays) -> QuickUnlockState.READY
    else -> QuickUnlockState.NEEDS_MASTER_PASSWORD
  }
}
