import { describe, expect, it } from "vitest";
import { importCounts, importSummary, mappingOf, plural, rowNotes, withField } from "./importPreview";
import type { ImportPreview, ImportPreviewRow } from "./vault";

function row(fields: Partial<ImportPreviewRow>): ImportPreviewRow {
  return {
    line: 2,
    title: "Example",
    username: "test@example.com",
    url: "https://example.com",
    hasPassword: true,
    hasNotes: false,
    hasOtp: false,
    otpError: null,
    status: "new",
    ...fields,
  };
}

describe("mappingOf / withField", () => {
  const preview: ImportPreview = {
    columns: [
      { header: "Title", field: "title", recognized: true },
      { header: "Group", field: "ignore", recognized: false },
    ],
    problem: null,
    rows: [],
  };

  it("lists the field of each column", () => {
    expect(mappingOf(preview)).toEqual(["title", "ignore"]);
  });

  it("changes one column without touching the original", () => {
    const mapping = mappingOf(preview);
    expect(withField(mapping, 1, "notes")).toEqual(["title", "notes"]);
    expect(mapping).toEqual(["title", "ignore"]);
  });
});

describe("importCounts", () => {
  it("counts imported and skipped rows", () => {
    const counts = importCounts([
      row({ hasOtp: true }),
      row({ status: "similar" }),
      row({ otpError: "only time-based codes (TOTP) are supported" }),
      row({ status: "duplicate", hasOtp: true }),
      row({ status: "empty" }),
    ]);
    expect(counts).toEqual({ toImport: 3, withOtp: 1, unreadableOtp: 1, similar: 1, duplicates: 1, empty: 1 });
  });

  it("handles no rows", () => {
    expect(importCounts([]).toImport).toBe(0);
  });
});

describe("importSummary", () => {
  it("mentions 2FA and skipped rows only when there are some", () => {
    expect(importSummary(importCounts([row({})]))).toBe("1 entry will be imported.");
    expect(
      importSummary(importCounts([row({ hasOtp: true }), row({}), row({ status: "duplicate" }), row({ status: "empty" })])),
    ).toBe("2 entries will be imported (1 with 2FA); skipped: 1 duplicate and 1 empty row.");
    expect(importSummary(importCounts([row({ status: "duplicate" }), row({ status: "duplicate" })]))).toBe(
      "0 entries will be imported; skipped: 2 duplicates.",
    );
  });
});

describe("rowNotes", () => {
  it("explains skipped rows only", () => {
    expect(rowNotes(row({ status: "duplicate", hasOtp: true }))).toEqual([
      { kind: "skipped", text: "Skipped: already in DLOCK" },
    ]);
    expect(rowNotes(row({ status: "empty" }))).toEqual([{ kind: "skipped", text: "Skipped: empty row" }]);
  });

  it("flags similar rows, missing passwords and 2FA", () => {
    expect(rowNotes(row({}))).toEqual([]);
    expect(rowNotes(row({ status: "similar", hasPassword: false, hasOtp: true }))).toEqual([
      { kind: "warning", text: "Similar entry exists (different password or 2FA)" },
      { kind: "warning", text: "No password" },
      { kind: "ok", text: "2FA" },
    ]);
    expect(rowNotes(row({ otpError: "not an otpauth:// link" }))).toEqual([
      { kind: "warning", text: "2FA can't be read (not an otpauth:// link); imported without it" },
    ]);
  });
});

describe("plural", () => {
  it("picks the singular for exactly one", () => {
    expect(plural(1, "entry", "entries")).toBe("1 entry");
    expect(plural(0, "entry", "entries")).toBe("0 entries");
  });
});
