import { describe, expect, it } from "vitest";
import {
  describeOtp,
  emptyForm,
  EntryFormValues,
  formFromDetails,
  isFormChanged,
  parseTags,
  toEntryInput,
  toOtpChange,
  validateEntry,
} from "./entryFormValues";
import type { EntryDetails } from "./vault";

const details: EntryDetails = {
  id: "1",
  title: "Example",
  username: "test@example.com",
  url: "https://example.com",
  notes: "Fake notes",
  tags: ["work", "test"],
  hasPassword: true,
  otp: null,
  otpError: null,
  passkey: null,
};

function form(fields: Partial<EntryFormValues>): EntryFormValues {
  return { ...emptyForm(), ...fields };
}

describe("parseTags", () => {
  it("splits on commas and semicolons and trims", () => {
    expect(parseTags(" work, test ;home ")).toEqual(["work", "test", "home"]);
  });

  it("drops empty tags and repeats", () => {
    expect(parseTags("work,, ,work;")).toEqual(["work"]);
  });

  it("returns no tags for empty text", () => {
    expect(parseTags("")).toEqual([]);
  });
});

describe("validateEntry", () => {
  it("needs a title", () => {
    expect(validateEntry(form({ title: "" }))).toBe("Enter a title.");
    expect(validateEntry(form({ title: "   " }))).toBe("Enter a title.");
  });

  it("accepts an entry with only a title", () => {
    expect(validateEntry(form({ title: "Example" }))).toBeNull();
  });

  it("needs the 2FA key or link while setting up 2FA", () => {
    expect(validateEntry(form({ title: "Example", otp: { mode: "set", text: "  " } }))).toBe(
      "Enter the 2FA setup key or otpauth:// link, or cancel the 2FA setup.",
    );
    expect(validateEntry(form({ title: "Example", otp: { mode: "set", text: "JBSWY3DPEHPK3PXP" } }))).toBeNull();
    expect(validateEntry(form({ title: "Example", otp: { mode: "remove" } }))).toBeNull();
  });
});

describe("toOtpChange", () => {
  it("keeps or removes", () => {
    expect(toOtpChange({ mode: "keep" })).toEqual({ kind: "keep" });
    expect(toOtpChange({ mode: "remove" })).toEqual({ kind: "remove" });
  });

  it("sends otpauth links as links, trimmed, in any case", () => {
    expect(toOtpChange({ mode: "set", text: " otpauth://totp/a?secret=JBSWY3DPEHPK3PXP\n" })).toEqual({
      kind: "link",
      link: "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP",
    });
    expect(toOtpChange({ mode: "set", text: "OTPAUTH://totp/a?secret=X" })).toEqual({
      kind: "link",
      link: "OTPAUTH://totp/a?secret=X",
    });
  });

  it("sends anything else as a setup key", () => {
    expect(toOtpChange({ mode: "set", text: " jbsw y3dp ehpk 3pxp " })).toEqual({
      kind: "setupKey",
      key: "jbsw y3dp ehpk 3pxp",
    });
  });
});

describe("describeOtp", () => {
  const info = { issuer: "Example", account: "test@example.com", algorithm: "SHA1", digits: 6, period: 30 } as const;

  it("names issuer and account", () => {
    expect(describeOtp(info)).toBe("Example (test@example.com)");
    expect(describeOtp({ ...info, account: "" })).toBe("Example");
    expect(describeOtp({ ...info, issuer: "" })).toBe("test@example.com");
    expect(describeOtp({ ...info, issuer: "", account: "" })).toBe("Set up");
  });
});

describe("formFromDetails", () => {
  it("fills the fields and leaves the password unloaded", () => {
    expect(formFromDetails(details)).toEqual({
      title: "Example",
      username: "test@example.com",
      password: null,
      url: "https://example.com",
      notes: "Fake notes",
      tags: "work, test",
      otp: { mode: "keep" },
    });
  });
});

describe("toEntryInput", () => {
  it("trims title, username and website but keeps password and notes as typed", () => {
    const input = toEntryInput(
      form({
        title: " Example ",
        username: " test@example.com ",
        password: " Test123! ",
        url: " https://example.com ",
        notes: " line\n",
        tags: "work, test",
      }),
    );
    expect(input).toEqual({
      title: "Example",
      username: "test@example.com",
      password: " Test123! ",
      url: "https://example.com",
      notes: " line\n",
      tags: ["work", "test"],
      otp: { kind: "keep" },
    });
  });

  it("sends a null password to keep the current one", () => {
    expect(toEntryInput(formFromDetails(details)).password).toBeNull();
  });
});

describe("isFormChanged", () => {
  const initial = formFromDetails(details);

  it("is false for an untouched form", () => {
    expect(isFormChanged(initial, { ...initial })).toBe(false);
  });

  it("ignores changes that don't change what is saved", () => {
    expect(isFormChanged(initial, { ...initial, title: "Example  ", tags: "work,test," })).toBe(false);
  });

  it("notices a changed field", () => {
    expect(isFormChanged(initial, { ...initial, notes: "Other notes" })).toBe(true);
  });

  it("notices a new password", () => {
    expect(isFormChanged(initial, { ...initial, password: "Test456!" })).toBe(true);
  });

  it("notices a password cleared on purpose", () => {
    expect(isFormChanged({ ...initial, password: "Test123!" }, { ...initial, password: "" })).toBe(true);
  });

  it("notices 2FA being set up or removed", () => {
    expect(isFormChanged(initial, { ...initial, otp: { mode: "set", text: "JBSWY3DPEHPK3PXP" } })).toBe(true);
    expect(isFormChanged(initial, { ...initial, otp: { mode: "remove" } })).toBe(true);
  });
});
