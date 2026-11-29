import { describe, expect, it } from "vitest";
import { newKey, pairingCode } from "./pairing";

const KEY = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

describe("pairing", () => {
  it("makes 64-hex-digit keys that differ every time", () => {
    const key = newKey();
    expect(key).toMatch(/^[0-9a-f]{64}$/);
    expect(newKey()).not.toBe(key);
  });

  it("shows the same code as DLOCK (browser.rs test vector)", async () => {
    expect(await pairingCode(KEY)).toBe("2A8-ABF");
    expect(await pairingCode(KEY.toUpperCase())).toBe("2A8-ABF");
  });
});
