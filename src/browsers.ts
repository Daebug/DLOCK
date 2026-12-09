import { invoke } from "@tauri-apps/api/core";
import { listen, UnlistenFn } from "@tauri-apps/api/event";

/** A browser waiting to be approved; `code` is also shown in the browser's DLOCK popup. */
export interface ApprovalRequest {
  browser: string;
  code: string;
}

/** A browser you approved (Windows). `keyHash` identifies it; it's not secret. */
export interface ApprovedBrowser {
  name: string;
  keyHash: string;
  /** Unix seconds. */
  added: number;
}

export interface BrowsersStatus {
  browsers: ApprovedBrowser[];
  /** Why browsers can't connect right now, if they can't. */
  problem: string | null;
}

export function pendingBrowserApproval(): Promise<ApprovalRequest | null> {
  return invoke<ApprovalRequest | null>("pending_browser_approval");
}

/** Answers the waiting browser whose `code` was shown; fails if another browser asked meanwhile. */
export function answerBrowserApproval(allow: boolean, code: string): Promise<void> {
  return invoke("answer_browser_approval", { allow, code });
}

export function listBrowsers(): Promise<BrowsersStatus> {
  return invoke<BrowsersStatus>("list_browsers");
}

export function removeBrowser(keyHash: string): Promise<void> {
  return invoke("remove_browser", { keyHash });
}

/** Calls `handler` when a browser asks to be approved. */
export function onBrowserApproval(handler: () => void): Promise<UnlistenFn> {
  return listen("browser-approval", handler);
}
