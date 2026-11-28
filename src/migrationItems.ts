import { sortEntries } from "./entries";
import type { EntrySummary } from "./vault";

/** What Apple Passwords doesn't export, with what to do about each. */
export const NOT_EXPORTED: { item: string; todo: string }[] = [
  {
    item: "Wi-Fi passwords",
    todo: "Open each network in Apple Passwords (Wi-Fi section on the iPhone) and add it to DLOCK by hand.",
  },
  {
    item: "Passkeys",
    todo: "Keep them in Apple Passwords for now, and make sure each of those sites also has a password saved in DLOCK.",
  },
  {
    item: "Sign in with Apple accounts",
    todo: "They have no password to export. Keep signing in with your Apple Account, or set a password on the site.",
  },
  {
    item: "Passwords in shared groups you didn't create",
    todo: "Copy them by hand, or ask the group's owner to export them.",
  },
];

/**
 * Entries with a website but no 2FA, sorted by title: the sites to check for 2FA. Computed from
 * the current list, so an entry drops off once its 2FA is set up in DLOCK.
 */
export function entriesMissing2fa<T extends EntrySummary>(entries: readonly T[]): T[] {
  return sortEntries(
    entries.filter((entry) => !entry.hasOtp && entry.url.trim() !== ""),
    "title",
  );
}
