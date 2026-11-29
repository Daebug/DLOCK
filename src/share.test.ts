import { describe, expect, it } from "vitest";
import { MIN_SHARE_PASSWORD, sharePasswordProblem, toggleChosen } from "./share";

describe("sharePasswordProblem", () => {
  it("asks for a long enough share password", () => {
    expect(sharePasswordProblem("")).not.toBeNull();
    expect(sharePasswordProblem("x".repeat(MIN_SHARE_PASSWORD - 1))).not.toBeNull();
    expect(sharePasswordProblem("x".repeat(MIN_SHARE_PASSWORD))).toBeNull();
    expect(sharePasswordProblem("fake-share-pass-phrase")).toBeNull();
  });
});

describe("toggleChosen", () => {
  it("adds and removes ids, keeping the order they were chosen in", () => {
    expect(toggleChosen([], "a")).toEqual(["a"]);
    expect(toggleChosen(["a"], "b")).toEqual(["a", "b"]);
    expect(toggleChosen(["a", "b"], "a")).toEqual(["b"]);
  });
});
