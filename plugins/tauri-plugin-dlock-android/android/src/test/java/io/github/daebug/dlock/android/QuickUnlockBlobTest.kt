package io.github.daebug.dlock.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class QuickUnlockBlobTest {
  private val day = 24L * 60 * 60 * 1000
  private val now = 1_800_000_000_000L
  private val blob = QuickUnlockBlob(7, now - day, ByteArray(12) { it.toByte() }, byteArrayOf(1, 2, 3, 4))

  @Test
  fun encodeThenDecodeGivesTheSameBlob() {
    val decoded = QuickUnlockBlob.decode(blob.encode())!!
    assertEquals(7, decoded.bootCount)
    assertEquals(now - day, decoded.lastMasterUnlockMillis)
    assertArrayEquals(blob.iv, decoded.iv)
    assertArrayEquals(blob.ciphertext, decoded.ciphertext)
  }

  @Test
  fun damagedFilesAreRejected() {
    val bytes = blob.encode()
    assertNull(QuickUnlockBlob.decode(ByteArray(0)))
    assertNull(QuickUnlockBlob.decode(bytes.copyOf(bytes.size - 1)))
    assertNull(QuickUnlockBlob.decode(bytes + 0))
    assertNull(QuickUnlockBlob.decode(bytes.copyOf().also { it[0] = 'X'.code.toByte() }))
    assertNull(QuickUnlockBlob.decode(bytes.copyOf().also { it[4] = 2 }))
  }

  @Test
  fun usableOnlyInTheSameBootAndWithinTheDays() {
    assertTrue(QuickUnlockRules.isUsable(blob, 7, now, 7))
    assertFalse("after a reboot", QuickUnlockRules.isUsable(blob, 8, now, 7))
    assertFalse("too old", QuickUnlockRules.isUsable(blob, 7, now + 6 * day, 7))
    assertFalse("clock set back", QuickUnlockRules.isUsable(blob, 7, now - 2 * day, 7))
  }

  @Test
  fun stateFollowsSettingsPhoneAndBlob() {
    fun state(enabled: Boolean = true, biometric: Boolean = true, blob: QuickUnlockBlob? = this.blob, boot: Int = 7) =
      QuickUnlockRules.state(enabled, biometric, blob, boot, now, 7)

    assertEquals(QuickUnlockState.READY, state())
    assertEquals(QuickUnlockState.OFF, state(enabled = false))
    assertEquals(QuickUnlockState.UNAVAILABLE, state(biometric = false))
    assertEquals(QuickUnlockState.UNAVAILABLE, state(boot = -1))
    assertEquals(QuickUnlockState.NEEDS_MASTER_PASSWORD, state(blob = null))
    assertEquals(QuickUnlockState.NEEDS_MASTER_PASSWORD, state(boot = 8))
  }

  @Test
  fun refreshingTheTimeKeepsTheEncryptedPassword() {
    val refreshed = blob.withLastMasterUnlock(now)
    assertEquals(now, refreshed.lastMasterUnlockMillis)
    assertArrayEquals(blob.ciphertext, refreshed.ciphertext)
  }
}
