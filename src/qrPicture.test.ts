import { describe, expect, it } from "vitest";
import {
  cameraProblem,
  dataUrlBase64,
  frameSize,
  MAX_FRAME_SIDE,
  MAX_PICTURE_BYTES,
  pastedPicture,
  pictureProblem,
} from "./qrPicture";

describe("frameSize", () => {
  it("keeps frames that already fit", () => {
    expect(frameSize(1280, 720)).toEqual({ width: 1280, height: 720 });
    expect(frameSize(640, 480)).toEqual({ width: 640, height: 480 });
  });

  it("shrinks larger frames, keeping their shape", () => {
    expect(frameSize(1920, 1080)).toEqual({ width: MAX_FRAME_SIDE, height: 720 });
    expect(frameSize(1080, 1920)).toEqual({ width: 720, height: MAX_FRAME_SIDE });
  });
});

describe("cameraProblem", () => {
  const named = (name: string) => Object.assign(new Error("x"), { name });

  it("explains a denied permission", () => {
    expect(cameraProblem(named("NotAllowedError"))).toContain("Camera access was denied");
  });

  it("explains a missing or busy camera", () => {
    expect(cameraProblem(named("NotFoundError"))).toContain("No camera was found");
    expect(cameraProblem(named("NotReadableError"))).toContain("in use by another app");
  });

  it("has a fallback for anything else", () => {
    expect(cameraProblem("odd")).toContain("couldn't be started");
  });
});

describe("dataUrlBase64", () => {
  it("keeps only the base64 part", () => {
    expect(dataUrlBase64("data:image/png;base64,iVBORw0KGgo=")).toBe("iVBORw0KGgo=");
    expect(dataUrlBase64("data:application/octet-stream;base64,")).toBe("");
  });
});

describe("pastedPicture", () => {
  it("finds the first picture", () => {
    const text = { type: "text/plain", size: 5 };
    const png = { type: "image/png", size: 100 };
    expect(pastedPicture([text, png])).toBe(png);
  });

  it("is null without a picture", () => {
    expect(pastedPicture([{ type: "text/plain", size: 5 }])).toBeNull();
    expect(pastedPicture([])).toBeNull();
  });
});

describe("pictureProblem", () => {
  it("accepts normal pictures", () => {
    expect(pictureProblem({ type: "image/jpeg", size: 3_000_000 })).toBeNull();
    expect(pictureProblem({ type: "image/png", size: MAX_PICTURE_BYTES })).toBeNull();
  });

  it("refuses empty and oversized files", () => {
    expect(pictureProblem({ type: "image/png", size: 0 })).toBe("The picture is empty.");
    expect(pictureProblem({ type: "image/png", size: MAX_PICTURE_BYTES + 1 })).toBe("The picture is too large.");
  });
});
