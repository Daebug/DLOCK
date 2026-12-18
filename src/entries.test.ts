import { describe, expect, it } from "vitest";
import {
  deletedText,
  displayTitle,
  entryInitial,
  entrySubtitle,
  filterSection,
  groupAudit,
  searchEntries,
  sortDeleted,
  sortEntries,
} from "./entries";
import type { DeletedRow, EntrySummary } from "./vault";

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
    wifi: false,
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

describe("entryInitial", () => {
  it("uppercases the first character, ignoring leading spaces", () => {
    expect(entryInitial({ title: "example" })).toBe("E");
    expect(entryInitial({ title: "  bank" })).toBe("B");
  });

  it("keeps an emoji whole", () => {
    expect(entryInitial({ title: "🔑 Keys" })).toBe("🔑");
  });

  it("uses ? for empty or blank titles", () => {
    expect(entryInitial({ title: "" })).toBe("?");
    expect(entryInitial({ title: "   " })).toBe("?");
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
  const network = entry({ title: "Network", wifi: true });
  const all = [plain, withCode, network];

  it("shows everything in All", () => {
    expect(titles(filterSection(all, "all"))).toEqual(["Plain", "With code", "Network"]);
  });

  it("shows only entries with 2FA in Codes", () => {
    expect(titles(filterSection(all, "codes"))).toEqual(["With code"]);
    expect(filterSection([plain], "codes")).toEqual([]);
  });

  it("splits Wi-Fi networks from passwords", () => {
    expect(titles(filterSection(all, "passwords"))).toEqual(["Plain", "With code"]);
    expect(titles(filterSection(all, "wifi"))).toEqual(["Network"]);
  });

  it("shows no live entries in Security and Recently Deleted (they have their own lists)", () => {
    expect(filterSection(all, "security")).toEqual([]);
    expect(filterSection(all, "deleted")).toEqual([]);
  });
});

describe("Recently Deleted", () => {
  const DAY = 24 * 60 * 60 * 1000;
  const now = 100 * DAY;

  function row(title: string, deleted: number | null): DeletedRow {
    return { id: title, title, username: "", url: "", deleted };
  }

  it("says how long ago an entry was deleted", () => {
    expect(deletedText(now - 1000, now)).toBe("Deleted today");
    expect(deletedText(now - DAY, now)).toBe("Deleted yesterday");
    expect(deletedText(now - 30 * DAY - 1, now)).toBe("Deleted 30 days ago");
    expect(deletedText(now + DAY, now)).toBe("Deleted today");
    expect(deletedText(null, now)).toBe("Deletion date unknown");
  });

  it("lists the most recently deleted first and unknown dates last", () => {
    const rows = [row("Unknown", null), row("Old", now - 9 * DAY), row("B", now), row("A", now)];
    expect(sortDeleted(rows).map((r) => r.title)).toEqual(["A", "B", "Old", "Unknown"]);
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

describe("groupAudit", () => {
  const bank = entry({ title: "Bank" });
  const shop = entry({ title: "Shop" });
  const mail = entry({ title: "Mail" });

  it("puts each finding in its group, sorted by title, and drops unknown ids", () => {
    const groups = groupAudit(
      [
        { id: shop.id, weak: true, reusedWith: 1, missingOtp: true },
        { id: bank.id, weak: false, reusedWith: 1, missingOtp: false },
        { id: mail.id, weak: true, reusedWith: 0, missingOtp: false },
        { id: "gone", weak: true, reusedWith: 0, missingOtp: true },
      ],
      [
        { id: shop.id, count: 9 },
        { id: "gone", count: 1 },
      ],
      [mail, shop, bank],
    );
    expect(titles(groups.leaked)).toEqual(["Shop"]);
    expect(titles(groups.weak)).toEqual(["Mail", "Shop"]);
    expect(titles(groups.reused)).toEqual(["Bank", "Shop"]);
    expect(titles(groups.missingOtp)).toEqual(["Shop"]);
  });

  it("is empty without findings", () => {
    expect(groupAudit([], [], [bank])).toEqual({ leaked: [], weak: [], reused: [], missingOtp: [] });
  });
});
