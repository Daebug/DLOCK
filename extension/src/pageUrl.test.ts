import { describe, expect, it } from "vitest";
import { pageHost, pageKind } from "./pageUrl";

describe("pageKind", () => {
  it("fills https pages and warns on http pages", () => {
    expect(pageKind("https://accounts.example.com/login")).toBe("secure");
    expect(pageKind("http://192.168.1.1/")).toBe("insecure");
  });

  it("never fills browser, extension or file pages", () => {
    for (const url of [
      "chrome://settings/",
      "brave://settings/",
      "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html",
      "file:///C:/login.html",
      "about:blank",
      "data:text/html,<input>",
      "not a url",
      "",
      undefined,
    ]) {
      expect(pageKind(url)).toBe("unsupported");
    }
  });

  it("gives the page's host", () => {
    expect(pageHost("https://www.Example.com:8443/login")).toBe("www.example.com");
  });
});
