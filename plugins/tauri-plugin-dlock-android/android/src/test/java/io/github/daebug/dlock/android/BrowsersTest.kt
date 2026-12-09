package io.github.daebug.dlock.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test

class BrowsersTest {
  // Chrome's release certificate, as Google's list writes it.
  private val chrome = "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"

  @Test
  fun fingerprintsFromTheListAreRead() {
    val bytes = Browsers.fingerprint(chrome)!!
    assertArrayEquals(byteArrayOf(0xF0.toByte(), 0xFD.toByte(), 0x6C, 0x5B), bytes.copyOf(4))
    assertArrayEquals(bytes, Browsers.fingerprint(chrome.lowercase()))
  }

  @Test
  fun anythingElseIsRefused() {
    assertNull(Browsers.fingerprint(""))
    assertNull(Browsers.fingerprint(chrome.substringBeforeLast(':')))
    assertNull(Browsers.fingerprint("$chrome:00"))
    assertNull(Browsers.fingerprint(chrome.replaceFirst("F0", "+1")))
    assertNull(Browsers.fingerprint(chrome.replaceFirst("F0", "G0")))
    assertNull(Browsers.fingerprint(chrome.replace(":", "")))
  }
}
