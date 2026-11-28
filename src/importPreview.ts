import type { ImportField, ImportPreview, ImportPreviewRow } from "./vault";

/** Dropdown labels for the column mapping, in the order they're offered. */
export const FIELD_LABELS: Record<ImportField, string> = {
  title: "Title",
  url: "Website",
  username: "Username",
  password: "Password",
  notes: "Notes",
  otp: "2FA (otpauth:// link)",
  ignore: "Don't import",
};

/** The field chosen for each column, in column order. */
export function mappingOf(preview: ImportPreview): ImportField[] {
  return preview.columns.map((column) => column.field);
}

/** The mapping with one column changed. */
export function withField(mapping: readonly ImportField[], index: number, field: ImportField): ImportField[] {
  return mapping.map((current, i) => (i === index ? field : current));
}

export interface ImportCounts {
  /** Rows that become entries (new or similar). */
  toImport: number;
  /** Of those, rows with readable 2FA. */
  withOtp: number;
  /** Of those, rows whose 2FA can't be read (imported without it). */
  unreadableOtp: number;
  /** Of those, rows similar to an existing entry or an earlier row. */
  similar: number;
  duplicates: number;
  empty: number;
}

export function importCounts(rows: readonly ImportPreviewRow[]): ImportCounts {
  const counts: ImportCounts = { toImport: 0, withOtp: 0, unreadableOtp: 0, similar: 0, duplicates: 0, empty: 0 };
  for (const row of rows) {
    if (row.status === "duplicate") {
      counts.duplicates += 1;
    } else if (row.status === "empty") {
      counts.empty += 1;
    } else {
      counts.toImport += 1;
      if (row.status === "similar") counts.similar += 1;
      if (row.hasOtp) counts.withOtp += 1;
      if (row.otpError !== null) counts.unreadableOtp += 1;
    }
  }
  return counts;
}

/** One line summing up what the import will do, e.g. "12 entries will be imported (3 with 2FA)." */
export function importSummary(counts: ImportCounts): string {
  const parts = [`${plural(counts.toImport, "entry", "entries")} will be imported`];
  if (counts.withOtp > 0) parts[0] += ` (${counts.withOtp} with 2FA)`;
  const skipped: string[] = [];
  if (counts.duplicates > 0) skipped.push(plural(counts.duplicates, "duplicate", "duplicates"));
  if (counts.empty > 0) skipped.push(plural(counts.empty, "empty row", "empty rows"));
  if (skipped.length > 0) parts.push(`skipped: ${skipped.join(" and ")}`);
  return `${parts.join("; ")}.`;
}

export type NoteKind = "ok" | "warning" | "skipped";

/** Short notes shown under a preview row. */
export function rowNotes(row: ImportPreviewRow): { kind: NoteKind; text: string }[] {
  if (row.status === "duplicate") return [{ kind: "skipped", text: "Skipped: already in DLOCK" }];
  if (row.status === "empty") return [{ kind: "skipped", text: "Skipped: empty row" }];
  const notes: { kind: NoteKind; text: string }[] = [];
  if (row.status === "similar") {
    notes.push({ kind: "warning", text: "Similar entry exists (different password or 2FA)" });
  }
  if (!row.hasPassword) notes.push({ kind: "warning", text: "No password" });
  if (row.hasOtp) notes.push({ kind: "ok", text: "2FA" });
  if (row.otpError !== null) {
    notes.push({ kind: "warning", text: `2FA can't be read (${row.otpError}); imported without it` });
  }
  return notes;
}

export function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}
