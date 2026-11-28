/** Same limit Rust enforces (`qr::MAX_IMAGE_BYTES`); checked here so a huge file isn't sent at all. */
export const MAX_PICTURE_BYTES = 20 * 1024 * 1024;

/** Shown when a chosen or pasted picture has no QR code in it. */
export const NO_QR_FOUND = "no QR code found in the picture";

/** Camera frames are shrunk to at most this width/height before they're sent to Rust. */
export const MAX_FRAME_SIDE = 1280;

interface PictureFile {
  type: string;
  size: number;
}

/** The first picture among pasted files (e.g. a Win+Shift+S screenshot), or null. */
export function pastedPicture<T extends PictureFile>(files: ArrayLike<T>): T | null {
  return Array.from(files).find((file) => file.type.startsWith("image/")) ?? null;
}

/** The base64 part of a `data:` URL, as returned by `FileReader.readAsDataURL`. */
export function dataUrlBase64(url: string): string {
  return url.slice(url.indexOf(",") + 1);
}

/** A picture as base64 text, the form Rust takes it in (Android's IPC can't send raw bytes). */
export function pictureBase64(file: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(dataUrlBase64(String(reader.result)));
    reader.onerror = () => reject(new Error("The picture couldn't be read."));
    reader.readAsDataURL(file);
  });
}

/** Why a picture can't be read for a QR code, or null if it can be sent. */
export function pictureProblem(file: PictureFile): string | null {
  if (file.size > MAX_PICTURE_BYTES) {
    return "The picture is too large.";
  }
  if (file.size === 0) {
    return "The picture is empty.";
  }
  return null;
}

/** The size a camera frame is drawn at: its own size, shrunk to fit `MAX_FRAME_SIDE`. */
export function frameSize(width: number, height: number): { width: number; height: number } {
  const scale = Math.min(1, MAX_FRAME_SIDE / Math.max(width, height));
  return { width: Math.round(width * scale), height: Math.round(height * scale) };
}

/** A readable message for a camera that couldn't be started (`getUserMedia` errors). */
export function cameraProblem(error: unknown): string {
  // DOMException (what getUserMedia rejects with) is an Error.
  switch (error instanceof Error ? error.name : "") {
    case "NotAllowedError":
      return "Camera access was denied. Allow it in Android Settings → Apps → DLOCK → Permissions, or choose a QR image.";
    case "NotFoundError":
    case "OverconstrainedError":
      return "No camera was found. Choose a QR image or type the setup key instead.";
    case "NotReadableError":
      return "The camera is in use by another app. Close it and try again.";
    default:
      return "The camera couldn't be started. Choose a QR image or type the setup key instead.";
  }
}
