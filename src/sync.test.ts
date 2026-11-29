import { describe, expect, it } from "vitest";
import { joinCounts, JoinRow, minutesSeconds, qrPath, summaryText } from "./sync";

describe("qrPath", () => {
  it("draws one square per dark module at its column and row", () => {
    expect(qrPath({ size: 2, dark: [true, false, false, true] })).toBe("M0 0h1v1h-1zM1 1h1v1h-1z");
  });

  it("draws nothing for an all-light code", () => {
    expect(qrPath({ size: 2, dark: [false, false, false, false] })).toBe("");
  });
});

describe("minutesSeconds", () => {
  it("formats the time left", () => {
    expect(minutesSeconds(299)).toBe("4:59");
    expect(minutesSeconds(60)).toBe("1:00");
    expect(minutesSeconds(0.2)).toBe("0:01");
    expect(minutesSeconds(-3)).toBe("0:00");
  });
});

describe("summaryText", () => {
  const none = { added: [], changed: [], deleted: [], keptOtp: [] };

  it("says when nothing changed", () => {
    expect(summaryText(none)).toBe("nothing changed");
  });

  it("lists only what changed", () => {
    expect(summaryText({ ...none, added: ["A", "B"], keptOtp: ["C"] })).toBe("2 added, 1 kept their 2FA");
  });
});

describe("joinCounts", () => {
  it("counts the rows by status", () => {
    const row = (status: JoinRow["status"]): JoinRow =>
      ({ id: "x", title: "x", username: "", url: "", group: "", hasOtp: false, status });
    expect(joinCounts({ rows: [row("new"), row("new"), row("similar")] })).toEqual({ new: 2, duplicate: 0, similar: 1 });
  });
});
