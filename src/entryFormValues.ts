import type { EntryDetails, EntryInput, OtpChange, OtpInfo } from "./vault";

/** The 2FA part of the form: leave as is, remove on save, or set from typed/pasted text. */
export type OtpFormValue = { mode: "keep" } | { mode: "remove" } | { mode: "set"; text: string };

/** What the entry form's fields hold. */
export interface EntryFormValues {
  title: string;
  username: string;
  /** null while an existing entry's password hasn't been loaded or replaced (it stays unchanged). */
  password: string | null;
  url: string;
  notes: string;
  /** Comma-separated, as typed. */
  tags: string;
  otp: OtpFormValue;
}

export function emptyForm(): EntryFormValues {
  return { title: "", username: "", password: "", url: "", notes: "", tags: "", otp: { mode: "keep" } };
}

/** The form for editing an existing entry; its password isn't loaded until the user asks. */
export function formFromDetails(details: EntryDetails): EntryFormValues {
  return {
    title: details.title,
    username: details.username,
    password: null,
    url: details.url,
    notes: details.notes,
    tags: details.tags.join(", "),
    otp: { mode: "keep" },
  };
}

/** Tags from comma- or semicolon-separated text: trimmed, without empty ones or repeats. */
export function parseTags(text: string): string[] {
  const tags = text
    .split(/[,;]/)
    .map((tag) => tag.trim())
    .filter(Boolean);
  return [...new Set(tags)];
}

/** A message for the user if the form can't be saved, otherwise null. */
export function validateEntry(values: EntryFormValues): string | null {
  if (values.title.trim() === "") {
    return "Enter a title.";
  }
  if (values.otp.mode === "set" && values.otp.text.trim() === "") {
    return "Enter the 2FA setup key or otpauth:// link, or cancel the 2FA setup.";
  }
  return null;
}

/** Text starting with `otpauth:` is a link; anything else is a setup key typed by hand. */
export function toOtpChange(value: OtpFormValue): OtpChange {
  if (value.mode !== "set") {
    return { kind: value.mode };
  }
  const text = value.text.trim();
  return /^otpauth:/i.test(text) ? { kind: "link", link: text } : { kind: "setupKey", key: text };
}

/** How the form names an entry's current 2FA: "Issuer (account)", either one, or a fallback. */
export function describeOtp(info: OtpInfo): string {
  if (info.issuer && info.account) {
    return `${info.issuer} (${info.account})`;
  }
  return info.issuer || info.account || "Set up";
}

/**
 * What gets saved. Title, username and website are trimmed; the password and notes are kept
 * exactly as typed (spaces can be part of them).
 */
export function toEntryInput(values: EntryFormValues): EntryInput {
  return {
    title: values.title.trim(),
    username: values.username.trim(),
    password: values.password,
    url: values.url.trim(),
    notes: values.notes,
    tags: parseTags(values.tags),
    otp: toOtpChange(values.otp),
  };
}

/** Whether saving would change anything compared with how the form started. */
export function isFormChanged(initial: EntryFormValues, current: EntryFormValues): boolean {
  return JSON.stringify(toEntryInput(initial)) !== JSON.stringify(toEntryInput(current));
}
