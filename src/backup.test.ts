import { describe, expect, it } from "vitest";
import { localDate } from "./backup";

describe("localDate", () => {
  it("pads month and day", () => {
    expect(localDate(new Date(2026, 0, 5))).toBe("2026-01-05");
    expect(localDate(new Date(2026, 10, 29))).toBe("2026-11-29");
  });
});
