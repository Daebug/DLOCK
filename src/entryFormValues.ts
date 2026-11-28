import type { EntryDetails, EntryInput } from "./vault";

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
}

export function emptyForm(): EntryFormValues {
  return { title: "", username: "", password: "", url: "", notes: "", tags: "" };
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
  return values.title.trim() === "" ? "Enter a title." : null;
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
  };
}

/** Whether saving would change anything compared with how the form started. */
export function isFormChanged(initial: EntryFormValues, current: EntryFormValues): boolean {
  return JSON.stringify(toEntryInput(initial)) !== JSON.stringify(toEntryInput(current));
}
