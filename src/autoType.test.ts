import { describe, expect, it } from "vitest";
import { autoTypeOrder } from "./autoType";
import type { EntrySummary } from "./vault";

function entry(title: string, url = ""): EntrySummary {
  return { id: title, title, username: "test@example.com", url, tags: [], created: null, modified: null, hasOtp: false, wifi: false };
}

const titles = (entries: EntrySummary[]) => entries.map((e) => e.title);

describe("autoTypeOrder", () => {
  it("puts entries named in the window title first, then entries whose website is in it", () => {
    const entries = [entry("Bank"), entry("Mail", "https://www.example.com/login"), entry("Steam")];
    expect(titles(autoTypeOrder(entries, "Steam Login"))).toEqual(["Steam", "Bank", "Mail"]);
    expect(titles(autoTypeOrder(entries, "example.com - Sign in - Google Chrome"))).toEqual(["Mail", "Bank", "Steam"]);
  });

  it("ignores case and keeps the given order otherwise", () => {
    const entries = [entry("b"), entry("Zoom"), entry("a")];
    expect(titles(autoTypeOrder(entries, "ZOOM Cloud Meetings"))).toEqual(["Zoom", "b", "a"]);
    expect(titles(autoTypeOrder(entries, "Notepad"))).toEqual(["b", "Zoom", "a"]);
  });

  it("doesn't match very short titles or unreadable websites", () => {
    const entries = [entry("Go"), entry("Other", "not a url ::"), entry("Last")];
    expect(titles(autoTypeOrder(entries, "Google Chrome"))).toEqual(["Go", "Other", "Last"]);
  });
});
