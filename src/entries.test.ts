import { describe, expect, it } from "vitest";
import { displayTitle, entrySubtitle, filterSection, searchEntries, sortEntries } from "./entries";
import type { EntrySummary } from "./vault";

let nextId = 0;

function entry(fields: Partial<EntrySummary>): EntrySummary {
  nextId += 1;
  return {
    id: String(nextId).padStart(4, "0"),
    title: "",
    username: "",
    url: "",
    tags: [],
    created: null,
    modified: null,
    hasOtp: false,
    ...fields,
  };
}

const titles = (entries: EntrySummary[]) => entries.map((e) => e.title);

describe("displayTitle", () => {
  it("returns the title", () => {
    expect(displayTitle({ title: "Example" })).toBe("Example");
  });

  it("uses a placeholder for empty or blank titles", () => {
    expect(displayTitle({ title: "" })).toBe("(no title)");
    expect(displayTitle({ title: "   " })).toBe("(no title)");
  });
});

describe("searchEntries", () => {
  const entries = [
    entry({ title: "Example Mail", username: "test@example.com", url: "https://mail.example.com" }),
    entry({ title: "Café Bank", username: "fake-user", tags: ["finance", "work"] }),
    entry({ title: "Router", url: "http://192.168.1.1" }),
  ];

  it("returns everything for a blank query", () => {
    expect(titles(searchEntries(entries, ""))).toEqual(titles(entries));
    expect(titles(searchEntries(entries, "   "))).toEqual(titles(entries));
  });

  it("matches the title, username, URL and tags", () => {
    expect(titles(searchEntries(entries, "router"))).toEqual(["Router"]);
    expect(titles(searchEntries(entries, "fake-user"))).toEqual(["Café Bank"]);
    expect(titles(searchEntries(entries, "192.168"))).toEqual(["Router"]);
    expect(titles(searchEntries(entries, "finance"))).toEqual(["Café Bank"]);
  });

  it("ignores case and accents", () => {
    expect(titles(searchEntries(entries, "CAFE"))).toEqual(["Café Bank"]);
    expect(titles(searchEntries(entries, "café"))).toEqual(["Café Bank"]);
  });

  it("needs every word, each in any field", () => {
    expect(titles(searchEntries(entries, "bank work"))).toEqual(["Café Bank"]);
    expect(titles(searchEntries(entries, "bank mail"))).toEqual([]);
  });

  it("returns nothing when nothing matches", () => {
    expect(searchEntries(entries, "nothing-like-this")).toEqual([]);
  });
});

describe("sortEntries", () => {
  it("returns a copy and leaves the input unchanged", () => {
    const input = [entry({ title: "b" }), entry({ title: "a" })];
    const sorted = sortEntries(input, "title");
    expect(titles(input)).toEqual(["b", "a"]);
    expect(sorted).not.toBe(input);
  });

  it("handles an empty list", () => {
    expect(sortEntries([], "title")).toEqual([]);
  });

  describe("title", () => {
    it("ignores case and accents", () => {
      const input = ["Zoo", "Éclair", "Banana", "apple"].map((title) => entry({ title }));
      expect(titles(sortEntries(input, "title"))).toEqual(["apple", "Banana", "Éclair", "Zoo"]);
    });

    it("orders numbers naturally", () => {
      const input = [entry({ title: "Site 10" }), entry({ title: "Site 2" })];
      expect(titles(sortEntries(input, "title"))).toEqual(["Site 2", "Site 10"]);
    });

    it("puts entries without a title last", () => {
      const input = [entry({ title: "" }), entry({ title: "Zebra" }), entry({ title: " " })];
      expect(titles(sortEntries(input, "title"))).toEqual(["Zebra", "", " "]);
    });

    it("breaks ties by username, then id", () => {
      const input = [
        entry({ title: "Mail", username: "bob@example.com" }),
        entry({ title: "Mail", username: "alice@example.com" }),
        entry({ title: "Mail", username: "alice@example.com" }),
      ];
      expect(sortEntries(input, "title").map((e) => e.id)).toEqual([input[1].id, input[2].id, input[0].id]);
    });
  });

  describe("website", () => {
    it("ignores the scheme and www., puts missing URLs last, ties by title", () => {
      const input = [
        entry({ title: "No URL" }),
        entry({ title: "C", url: "https://www.c.example" }),
        entry({ title: "A2", url: "http://a.example" }),
        entry({ title: "B", url: "b.example" }),
        entry({ title: "A1", url: "https://a.example" }),
      ];
      expect(titles(sortEntries(input, "website"))).toEqual(["A1", "A2", "B", "C", "No URL"]);
    });
  });

  describe.each(["modified", "created"] as const)("%s", (order) => {
    it("puts the newest first, missing dates last, ties by title", () => {
      const input = [
        entry({ title: "No date" }),
        entry({ title: "Old", [order]: 1_000 }),
        entry({ title: "New B", [order]: 3_000 }),
        entry({ title: "New A", [order]: 3_000 }),
      ];
      expect(titles(sortEntries(input, order))).toEqual(["New A", "New B", "Old", "No date"]);
    });
  });
});

describe("filterSection", () => {
  const plain = entry({ title: "Plain" });
  const withCode = entry({ title: "With code", hasOtp: true });

  it("shows everything in All", () => {
    expect(titles(filterSection([plain, withCode], "all"))).toEqual(["Plain", "With code"]);
  });

  it("shows only entries with 2FA in Codes", () => {
    expect(titles(filterSection([plain, withCode], "codes"))).toEqual(["With code"]);
    expect(filterSection([plain], "codes")).toEqual([]);
  });
});

describe("entrySubtitle", () => {
  const login = entry({ username: "test@example.com", url: "https://example.com" });

  it("shows the website when sorting by website, else the username", () => {
    expect(entrySubtitle(login, "website")).toBe("https://example.com");
    expect(entrySubtitle(login, "title")).toBe("test@example.com");
    expect(entrySubtitle(login, "modified")).toBe("test@example.com");
  });
});
