import { describe, expect, it } from "vitest";
import { fillPlan, FillAnswer } from "./fillPlan";
import type { PageForm } from "./page";

const form: PageForm = {
  url: "https://example.com/login",
  fields: Array.from({ length: 4 }, () => ({
    htmlType: "text",
    htmlName: "",
    htmlId: "",
    htmlAutocomplete: "",
    hintText: "",
    isText: true,
  })),
};

function answer(fields: FillAnswer["fields"], otp: string | null = null): FillAnswer {
  return { fields, values: { username: "test@example.com", password: "Test123!", otp } };
}

describe("fillPlan", () => {
  it("fills the username and every password field of the described page", () => {
    expect(fillPlan(form, answer({ username: 0, passwords: [1, 2], otp: null }))).toEqual({
      url: form.url,
      count: 4,
      items: [
        { index: 0, value: "test@example.com" },
        { index: 1, value: "Test123!" },
        { index: 2, value: "Test123!" },
      ],
    });
  });

  it("fills a code field with the current code", () => {
    expect(fillPlan(form, answer({ username: null, passwords: [], otp: 3 }, "123456"))?.items).toEqual([
      { index: 3, value: "123456" },
    ]);
  });

  it("has nothing to fill without matching fields or values", () => {
    expect(fillPlan(form, answer({ username: null, passwords: [], otp: null }))).toBeNull();
    expect(fillPlan(form, answer({ username: null, passwords: [], otp: 3 }))).toBeNull();
  });
});
