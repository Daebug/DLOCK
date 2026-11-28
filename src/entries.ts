import type { EntrySummary } from "./vault";

export type SortOrder = "title" | "website" | "modified" | "created";

export const SORT_LABELS: Record<SortOrder, string> = {
  title: "Title",
  website: "Website",
  modified: "Date edited",
  created: "Date created",
};

/** Which entries the list shows: all of them, or only those with 2FA (Apple's "Codes"). */
export type Section = "all" | "codes";

export const SECTION_LABELS: Record<Section, string> = {
  all: "All",
  codes: "Codes",
};

/** The entries that belong in a section. */
export function filterSection<T extends EntrySummary>(entries: readonly T[], section: Section): T[] {
  return section === "codes" ? entries.filter((entry) => entry.hasOtp) : [...entries];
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
