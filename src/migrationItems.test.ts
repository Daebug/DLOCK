import { describe, expect, it } from "vitest";
import { entriesMissing2fa } from "./migrationItems";
import type { EntrySummary } from "./vault";

function entry(fields: Partial<EntrySummary>): EntrySummary {
  return {
    id: fields.title ?? "",
    title: "",
    username: "",
    url: "https://example.com",
    tags: [],
    created: null,
    modified: null,
    hasOtp: false,
    wifi: false,
    ...fields,
  };
}

describe("entriesMissing2fa", () => {
  it("lists entries with a website and no 2FA, sorted by title", () => {
    const entries = [
      entry({ title: "Shop" }),
      entry({ title: "Bank", hasOtp: true }),
      entry({ title: "Door code", url: "" }),
      entry({ title: "Blank site", url: "   " }),
      entry({ title: "Café" }),
    ];
    expect(entriesMissing2fa(entries).map((e) => e.title)).toEqual(["Café", "Shop"]);
  });

  it("is empty when every site has 2FA", () => {
    expect(entriesMissing2fa([entry({ title: "Bank", hasOtp: true })])).toEqual([]);
  });
});
