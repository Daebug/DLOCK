import { describe, expect, it } from "vitest";
import {
  BACKGROUND_LOCK_SECONDS,
  choicesWith,
  daysLabel,
  IDLE_LOCK_MINUTES,
  keepDaysLabel,
  MASTER_PASSWORD_DAYS,
  minutesLabel,
  RECENTLY_DELETED_DAYS,
  secondsLabel,
} from "./settingsValues";

describe("labels", () => {
  it("names minutes", () => {
    expect(minutesLabel(1)).toBe("1 minute");
    expect(minutesLabel(5)).toBe("5 minutes");
    expect(minutesLabel(60)).toBe("1 hour");
  });

  it("names days", () => {
    expect(daysLabel(1)).toBe("Every day");
    expect(daysLabel(7)).toBe("Every 7 days");
  });

  it("names seconds", () => {
    expect(secondsLabel(0)).toBe("Immediately");
    expect(secondsLabel(30)).toBe("30 seconds");
    expect(secondsLabel(60)).toBe("1 minute");
    expect(secondsLabel(300)).toBe("5 minutes");
    expect(secondsLabel(90)).toBe("90 seconds");
  });
});

describe("choicesWith", () => {
  it("keeps the list when the current value is in it", () => {
    expect(choicesWith(IDLE_LOCK_MINUTES, 5)).toBe(IDLE_LOCK_MINUTES);
  });

  it("adds a value that isn't offered, in order", () => {
    expect(choicesWith(BACKGROUND_LOCK_SECONDS, 90)).toEqual([0, 30, 60, 90, 300]);
  });

  it("offers the defaults (5 minutes idle, 1 minute in the background, 7 days)", () => {
    expect(IDLE_LOCK_MINUTES).toContain(5);
    expect(BACKGROUND_LOCK_SECONDS).toContain(60);
    expect(MASTER_PASSWORD_DAYS).toContain(7);
  });
});

describe("Recently Deleted choices", () => {
  it("names the days, with 0 as never", () => {
    expect(keepDaysLabel(30)).toBe("30 days");
    expect(keepDaysLabel(1)).toBe("1 day");
    expect(keepDaysLabel(0)).toBe("Never");
  });

  it("keeps Never last when another value is added", () => {
    expect(choicesWith(RECENTLY_DELETED_DAYS, 30)).toEqual([7, 14, 30, 60, 90, 0]);
    expect(choicesWith(RECENTLY_DELETED_DAYS, 0)).toEqual([7, 14, 30, 60, 90, 0]);
    expect(choicesWith(RECENTLY_DELETED_DAYS, 45)).toEqual([7, 14, 30, 45, 60, 90, 0]);
  });
});
