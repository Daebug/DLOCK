import { describe, expect, it } from "vitest";
import { checkNewPassword } from "./passwordCheck";

describe("checkNewPassword", () => {
  it("rejects an empty password", () => {
    expect(checkNewPassword("", "")).toBe("Enter a master password.");
  });

  it("rejects passwords that don't match", () => {
    expect(checkNewPassword("Test123!", "Test123?")).toBe("The passwords don't match.");
  });

  it("accepts matching passwords", () => {
    expect(checkNewPassword("Test123!", "Test123!")).toBeNull();
  });

  it("leaves whitespace-only passwords to the vault to decide", () => {
    expect(checkNewPassword("   ", "   ")).toBeNull();
  });
});
