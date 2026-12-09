import { describe, expect, it } from "vitest";
import { formatCode, isExpired, nextChange, ringFraction, secondsLeft } from "./otpCountdown";
import type { OtpCodeRow } from "./vault";

describe("ringFraction", () => {
  it("is the share of the period left", () => {
    expect(ringFraction(30, 30, 0)).toBe(1);
    expect(ringFraction(30, 30, 15_000)).toBe(0.5);
    expect(ringFraction(60, 60, 45_000)).toBe(0.25);
  });

  it("stays between 0 and 1", () => {
    expect(ringFraction(30, 30, 31_000)).toBe(0);
    // The clock ran slightly behind the code's start.
    expect(ringFraction(30, 30, -2_000)).toBe(1);
  });

  it("is 0 for a period that isn't positive", () => {
    expect(ringFraction(30, 0, 0)).toBe(0);
  });
});

describe("secondsLeft", () => {
  it("counts whole seconds up to the change", () => {
    expect(secondsLeft(30, 0)).toBe(30);
    expect(secondsLeft(30, 29_001)).toBe(1);
    expect(secondsLeft(30, 0.5)).toBe(30);
    expect(secondsLeft(30, 29_999)).toBe(1);
  });

  it("never goes below zero", () => {
    expect(secondsLeft(30, 30_000)).toBe(0);
    expect(secondsLeft(30, 95_000)).toBe(0);
  });
});

describe("isExpired", () => {
  it("is true from the change time on", () => {
    expect(isExpired(30, 29_999)).toBe(false);
    expect(isExpired(30, 30_000)).toBe(true);
    expect(isExpired(30, 31_000)).toBe(true);
  });
});

describe("nextChange", () => {
  const row = (validUntil: number | null): OtpCodeRow => ({
    id: String(validUntil),
    code: validUntil === null ? null : { code: "123456", period: 30, validUntil },
    error: validUntil === null ? "unreadable" : null,
  });

  it("is the earliest change among codes", () => {
    expect(nextChange([row(60), row(30), row(90)])).toBe(30);
  });

  it("ignores rows without a code", () => {
    expect(nextChange([row(null), row(60)])).toBe(60);
    expect(nextChange([row(null)])).toBeNull();
    expect(nextChange([])).toBeNull();
  });
});

describe("formatCode", () => {
  it("splits 6, 7 and 8 digit codes", () => {
    expect(formatCode("123456")).toBe("123 456");
    expect(formatCode("1234567")).toBe("123 4567");
    expect(formatCode("12345678")).toBe("1234 5678");
  });

  it("keeps leading zeros and leaves short text alone", () => {
    expect(formatCode("012345")).toBe("012 345");
    expect(formatCode("12")).toBe("12");
    expect(formatCode("")).toBe("");
  });
});
