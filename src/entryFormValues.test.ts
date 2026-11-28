import { describe, expect, it } from "vitest";
import {
  emptyForm,
  EntryFormValues,
  formFromDetails,
  isFormChanged,
  parseTags,
  toEntryInput,
  validateEntry,
} from "./entryFormValues";

const details = {
  id: "1",
  title: "Example",
  username: "test@example.com",
  url: "https://example.com",
  notes: "Fake notes",
  tags: ["work", "test"],
  hasPassword: true,
};

function form(fields: Partial<EntryFormValues>): EntryFormValues {
  return { ...emptyForm(), ...fields };
}

describe("parseTags", () => {
  it("splits on commas and semicolons and trims", () => {
    expect(parseTags(" work, test ;home ")).toEqual(["work", "test", "home"]);
  });

  it("drops empty tags and repeats", () => {
    expect(parseTags("work,, ,work;")).toEqual(["work"]);
  });

  it("returns no tags for empty text", () => {
    expect(parseTags("")).toEqual([]);
  });
});

describe("validateEntry", () => {
  it("needs a title", () => {
    expect(validateEntry(form({ title: "" }))).toBe("Enter a title.");
    expect(validateEntry(form({ title: "   " }))).toBe("Enter a title.");
  });

  it("accepts an entry with only a title", () => {
    expect(validateEntry(form({ title: "Example" }))).toBeNull();
  });
});

describe("formFromDetails", () => {
  it("fills the fields and leaves the password unloaded", () => {
    expect(formFromDetails(details)).toEqual({
      title: "Example",
      username: "test@example.com",
      password: null,
      url: "https://example.com",
      notes: "Fake notes",
      tags: "work, test",
    });
  });
});

describe("toEntryInput", () => {
  it("trims title, username and website but keeps password and notes as typed", () => {
    const input = toEntryInput(
      form({
        title: " Example ",
        username: " test@example.com ",
        password: " Test123! ",
        url: " https://example.com ",
        notes: " line\n",
        tags: "work, test",
      }),
    );
    expect(input).toEqual({
      title: "Example",
      username: "test@example.com",
      password: " Test123! ",
      url: "https://example.com",
      notes: " line\n",
      tags: ["work", "test"],
    });
  });

  it("sends a null password to keep the current one", () => {
    expect(toEntryInput(formFromDetails(details)).password).toBeNull();
  });
});

describe("isFormChanged", () => {
  const initial = formFromDetails(details);

  it("is false for an untouched form", () => {
    expect(isFormChanged(initial, { ...initial })).toBe(false);
  });

  it("ignores changes that don't change what is saved", () => {
    expect(isFormChanged(initial, { ...initial, title: "Example  ", tags: "work,test," })).toBe(false);
  });

  it("notices a changed field", () => {
    expect(isFormChanged(initial, { ...initial, notes: "Other notes" })).toBe(true);
  });

  it("notices a new password", () => {
    expect(isFormChanged(initial, { ...initial, password: "Test456!" })).toBe(true);
  });

  it("notices a password cleared on purpose", () => {
    expect(isFormChanged({ ...initial, password: "Test123!" }, { ...initial, password: "" })).toBe(true);
  });
});
