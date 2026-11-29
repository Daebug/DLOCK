import { describe, expect, it } from "vitest";
import { throttle } from "./activity";

describe("throttle", () => {
  it("reports the first activity and then at most once per interval", () => {
    let time = 0;
    let reports = 0;
    const onActivity = throttle(() => reports++, 10_000, () => time);

    onActivity();
    expect(reports).toBe(1);
    time = 9_999;
    onActivity();
    expect(reports).toBe(1);
    time = 10_000;
    onActivity();
    expect(reports).toBe(2);
  });

  it("reports again after a long pause", () => {
    let time = 0;
    let reports = 0;
    const onActivity = throttle(() => reports++, 10_000, () => time);

    onActivity();
    time = 600_000;
    onActivity();
    expect(reports).toBe(2);
  });
});
