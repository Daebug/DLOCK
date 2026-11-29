import { invoke } from "@tauri-apps/api/core";
import { listen, UnlistenFn } from "@tauri-apps/api/event";
import type { EntrySummary } from "./vault";

/** Windows auto-type (see `src-tauri/src/autotype.rs`). */

export interface AutoTypeStatus {
  hotkey: string;
  /** Why the hotkey doesn't work, if it doesn't. */
  problem: string | null;
}

export function autoTypeStatus(): Promise<AutoTypeStatus> {
  return invoke<AutoTypeStatus>("auto_type_status");
}

/** The title of the window waiting to be typed into, or null. */
export function pendingAutoType(): Promise<string | null> {
  return invoke<string | null>("pending_auto_type");
}

export function cancelAutoType(): Promise<void> {
  return invoke("cancel_auto_type");
}

/** Switches back to the waiting window and types the entry's username, Tab and password. */
export function autoType(id: string): Promise<void> {
  return invoke("auto_type", { id });
}

/** Calls `handler` with the window's title when the auto-type hotkey is pressed. */
export function onAutoTypeRequest(handler: (windowTitle: string) => void): Promise<UnlistenFn> {
  return listen<string>("auto-type-request", (event) => handler(event.payload));
}

/** Shorter entry titles than this aren't looked for in window titles (too many false matches). */
const MIN_TITLE_LENGTH = 3;

/**
 * Entries that fit the window first: its title contains the entry's title, then its website's
 * host (browsers show it in the title). Otherwise the given order is kept.
 */
export function autoTypeOrder<T extends EntrySummary>(entries: readonly T[], windowTitle: string): T[] {
  const window = windowTitle.toLowerCase();
  const score = (entry: T) => {
    const title = entry.title.trim().toLowerCase();
    if (title.length >= MIN_TITLE_LENGTH && window.includes(title)) return 2;
    const host = hostOf(entry.url);
    return host && window.includes(host) ? 1 : 0;
  };
  return entries
    .map((entry, index) => ({ entry, index, score: score(entry) }))
    .sort((a, b) => b.score - a.score || a.index - b.index)
    .map(({ entry }) => entry);
}

function hostOf(url: string): string {
  const text = url.trim();
  if (!text) return "";
  try {
    return new URL(text.includes("://") ? text : `https://${text}`).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}
