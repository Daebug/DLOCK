import type { AuditRow, DeletedRow, EntrySummary, LeakRow } from "./vault";

export type SortOrder = "title" | "website" | "modified" | "created";

export const SORT_LABELS: Record<SortOrder, string> = {
  title: "Title",
  website: "Website",
  modified: "Date edited",
  created: "Date created",
};

/**
 * Which entries the list shows, like Apple Passwords' sections: everything, logins (not Wi-Fi),
 * entries with 2FA, Wi-Fi networks, or Recently Deleted (the Recycle Bin, listed separately).
 */
export type Section = "all" | "passwords" | "codes" | "wifi" | "security" | "deleted";

export const SECTION_LABELS: Record<Section, string> = {
  all: "All",
  passwords: "Passwords",
  codes: "Codes",
  wifi: "Wi-Fi",
  security: "Security",
  deleted: "Deleted",
};

/** What a section says when it has no entries. */
export const SECTION_EMPTY: Record<Section, string> = {
  all: "No entries yet.",
  passwords: "No passwords yet.",
  codes: "No entries with 2FA codes yet.",
  wifi: "No Wi-Fi networks yet.",
  security: "No security problems found.",
  deleted: "Nothing in Recently Deleted.",
};

/**
 * The entries that belong in a section. Security and Recently Deleted have their own lists (the
 * audit's findings, the Recycle Bin), so they take none of these.
 */
export function filterSection<T extends EntrySummary>(entries: readonly T[], section: Section): T[] {
  switch (section) {
    case "all":
      return [...entries];
    case "passwords":
      return entries.filter((entry) => !entry.wifi);
    case "codes":
      return entries.filter((entry) => entry.hasOtp);
    case "wifi":
      return entries.filter((entry) => entry.wifi);
    case "security":
    case "deleted":
      return [];
  }
}

/** The second line of a list row: the website when sorting by website, else the username. */
export function entrySubtitle(entry: EntrySummary, order: SortOrder): string {
  return order === "website" ? entry.url : entry.username;
}

/** Ignores case and accents, and orders numbers naturally ("2" before "10"). */
const collator = new Intl.Collator(undefined, { sensitivity: "base", numeric: true });

function isBlank(text: string): boolean {
  return text.trim() === "";
}

/** The entry's title, or a placeholder when it has none. */
export function displayTitle(entry: { title: string }): string {
  return isBlank(entry.title) ? "(no title)" : entry.title;
}

/** The first character of the title, uppercased, for the row's monogram ("?" without a title). */
export function entryInitial(entry: { title: string }): string {
  // Array.from splits by code point, so an emoji stays whole.
  const first = Array.from(entry.title.trim())[0];
  return first === undefined ? "?" : first.toLocaleUpperCase();
}

/** Lowercase without accents, so "Café" matches "cafe". */
function fold(text: string): string {
  return text.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
}

/**
 * Entries where every word of the query appears in the title, username, URL or a tag, ignoring
 * case and accents. A blank query matches everything.
 */
export function searchEntries<T extends EntrySummary>(entries: readonly T[], query: string): T[] {
  const words = fold(query).split(/\s+/).filter(Boolean);
  if (words.length === 0) {
    return [...entries];
  }
  return entries.filter((entry) => {
    // Fields are joined with a newline; words never contain one, so no match spans two fields.
    const text = fold([entry.title, entry.username, entry.url, ...entry.tags].join("\n"));
    return words.every((word) => text.includes(word));
  });
}

/** Blank text goes last. */
function compareText(a: string, b: string): number {
  if (isBlank(a) !== isBlank(b)) {
    return isBlank(a) ? 1 : -1;
  }
  return collator.compare(a, b);
}

/** Title, then username, then id, so the order never changes between loads. */
function compareTitles(a: EntrySummary, b: EntrySummary): number {
  return (
    compareText(a.title, b.title) ||
    compareText(a.username, b.username) ||
    (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
  );
}

/** The URL without its scheme and a leading "www.", so "https://www.b.com" sorts under "b". */
function websiteKey(url: string): string {
  return url
    .trim()
    .replace(/^[a-z][a-z\d+.-]*:\/\//i, "")
    .replace(/^www\./i, "");
}

/** Newest first; missing dates last. */
function compareNewestFirst(a: number | null, b: number | null): number {
  if (a === null || b === null) {
    return a === b ? 0 : a === null ? 1 : -1;
  }
  return b - a;
}

const comparators: Record<SortOrder, (a: EntrySummary, b: EntrySummary) => number> = {
  title: compareTitles,
  website: (a, b) => compareText(websiteKey(a.url), websiteKey(b.url)) || compareTitles(a, b),
  modified: (a, b) => compareNewestFirst(a.modified, b.modified) || compareTitles(a, b),
  created: (a, b) => compareNewestFirst(a.created, b.created) || compareTitles(a, b),
};

/** A sorted copy; ties are ordered by title. */
export function sortEntries<T extends EntrySummary>(entries: readonly T[], order: SortOrder): T[] {
  return [...entries].sort(comparators[order]);
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** "Deleted today", "Deleted 3 days ago"…; `deleted` and `now` in Unix milliseconds. */
export function deletedText(deleted: number | null, now: number): string {
  if (deleted === null) {
    return "Deletion date unknown";
  }
  const days = Math.max(0, Math.floor((now - deleted) / DAY_MS));
  return days === 0 ? "Deleted today" : days === 1 ? "Deleted yesterday" : `Deleted ${days} days ago`;
}

/** Recently Deleted rows, most recently deleted first; unknown dates last, then by title. */
export function sortDeleted(rows: readonly DeletedRow[]): DeletedRow[] {
  return [...rows].sort(
    (a, b) => compareNewestFirst(a.deleted, b.deleted) || compareText(a.title, b.title) || (a.id < b.id ? -1 : 1),
  );
}

/** The Security section's groups, each sorted by title (an entry can be in several). */
export interface AuditGroups<T> {
  leaked: T[];
  weak: T[];
  reused: T[];
  missingOtp: T[];
}

/**
 * Matches the audit's findings and the leak check's results to the listed entries (findings for
 * entries not listed are dropped).
 */
export function groupAudit<T extends EntrySummary>(
  rows: readonly AuditRow[],
  leaks: readonly LeakRow[],
  entries: readonly T[],
): AuditGroups<T> {
  const byId = new Map(entries.map((entry) => [entry.id, entry]));
  const listed = (ids: string[]) =>
    sortEntries(
      ids.flatMap((id) => byId.get(id) ?? []),
      "title",
    );
  const pick = (keep: (row: AuditRow) => boolean) => listed(rows.filter(keep).map((row) => row.id));
  return {
    leaked: listed(leaks.map((leak) => leak.id)),
    weak: pick((row) => row.weak),
    reused: pick((row) => row.reusedWith > 0),
    missingOtp: pick((row) => row.missingOtp),
  };
}
