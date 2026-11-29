// DLOCK's popup: talks to the DLOCK app through the native messaging host, lists the logins for
// the current page and fills the one you pick. Nothing is stored except this browser's pairing key.

import { fillPlan, FillAnswer } from "./fillPlan.js";
import { runOnPage, PageForm } from "./page.js";
import { pageHost, pageKind } from "./pageUrl.js";
import { newKey, pairingCode } from "./pairing.js";

/** Name of DLOCK's native messaging host (its registry key and manifest). */
const HOST_NAME = "io.github.daebug.dlock";
const KEY_STORAGE = "pairingKey";
/** How often the popup checks again while waiting for you in DLOCK. */
const POLL_MS = 1000;

interface Entry {
  id: string;
  title: string;
  username: string;
  hasOtp: boolean;
}

type Answer = Record<string, unknown>;

const message = document.getElementById("message") as HTMLParagraphElement;
const action = document.getElementById("action") as HTMLButtonElement;
const list = document.getElementById("entries") as HTMLUListElement;

/** The connection to DLOCK. One request at a time; the host answers in order. */
class Dlock {
  private port = chrome.runtime.connectNative(HOST_NAME);
  private waiting: { resolve: (answer: Answer) => void; reject: (error: Error) => void } | null = null;
  private closed: string | null = null;

  constructor() {
    this.port.onMessage.addListener((answer) => {
      const waiting = this.waiting;
      this.waiting = null;
      waiting?.resolve(answer as Answer);
    });
    this.port.onDisconnect.addListener(() => {
      this.closed = chrome.runtime.lastError?.message ?? "DLOCK closed the connection.";
      this.waiting?.reject(new Error(this.closed));
      this.waiting = null;
    });
  }

  async send(request: Answer): Promise<Answer> {
    if (this.closed) throw new Error(this.closed);
    const answer = await new Promise<Answer>((resolve, reject) => {
      this.waiting = { resolve, reject };
      this.port.postMessage(request);
    });
    if (answer.error === "notRunning") throw new Error("Open DLOCK on this PC first.");
    return answer;
  }
}

function show(text: string, className = "") {
  message.textContent = text;
  message.className = className;
}

function showAction(label: string, onClick: () => void) {
  action.textContent = label;
  action.hidden = false;
  action.onclick = onClick;
}

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function pairingKey(): Promise<string> {
  const stored = (await chrome.storage.local.get(KEY_STORAGE))[KEY_STORAGE];
  if (typeof stored === "string") return stored;
  const key = newKey();
  await chrome.storage.local.set({ [KEY_STORAGE]: key });
  return key;
}

/** Brave adds `navigator.brave`; Chrome doesn't. */
function browserName(): string {
  return "brave" in navigator ? "Brave" : "Chrome";
}

/** Says hello until DLOCK approves this browser (or you deny it). */
async function pair(dlock: Dlock): Promise<boolean> {
  const key = await pairingKey();
  const hello = { type: "hello", key, browser: browserName() };
  let answer = await dlock.send(hello);
  if (answer.pairing === "pending") {
    const code = document.createElement("span");
    code.className = "code";
    code.textContent = await pairingCode(key);
    message.replaceChildren("Allow this browser in DLOCK (unlock DLOCK first if needed). DLOCK shows the code ", code);
    while (answer.pairing === "pending") {
      await sleep(POLL_MS);
      answer = await dlock.send(hello);
    }
  }
  if (answer.pairing === "denied") {
    show("DLOCK refused this browser. Restart DLOCK to be asked again.");
    return false;
  }
  if (answer.pairing !== "approved") throw new Error(errorText(answer.error));
  return true;
}

/** Waits until the vault is unlocked; offers to bring DLOCK to the front. */
async function waitForUnlock(dlock: Dlock) {
  let answer = await dlock.send({ type: "status" });
  if (answer.locked !== true) return;
  show("DLOCK is locked. Unlock it, then come back here.");
  showAction("Open DLOCK", () => void dlock.send({ type: "show" }).catch(fail));
  while (answer.locked === true) {
    await sleep(POLL_MS);
    answer = await dlock.send({ type: "status" });
  }
  action.hidden = true;
}

async function fill(dlock: Dlock, tabId: number, entry: Entry) {
  const target = { tabId, frameIds: [0] };
  const [described] = await chrome.scripting.executeScript({ target, func: runOnPage, args: [null] });
  const form = described?.result as PageForm | undefined;
  if (!form) throw new Error("DLOCK can't read this page.");
  const answer = await dlock.send({ type: "fill", id: entry.id, url: form.url, fields: form.fields });
  if (answer.error) throw new Error(errorText(answer.error));
  const plan = fillPlan(form, answer as unknown as FillAnswer);
  if (!plan) {
    show(
      entry.hasOtp
        ? "No login or code fields found on this page. You can copy the 2FA code instead."
        : "No login fields found on this page.",
    );
    return;
  }
  const [filled] = await chrome.scripting.executeScript({ target, func: runOnPage, args: [plan] });
  if (filled?.result !== true) throw new Error("The page changed. Open DLOCK's popup again.");
  window.close();
}

async function copyCode(dlock: Dlock, url: string, entry: Entry) {
  const answer = await dlock.send({ type: "copyCode", id: entry.id, url });
  if (answer.error) throw new Error(errorText(answer.error));
  show("2FA code copied. DLOCK clears the clipboard after 30 seconds.");
}

function errorText(error: unknown): string {
  switch (error) {
    case "locked":
      return "DLOCK locked meanwhile. Open the popup again after unlocking.";
    case "noMatch":
      return "This login doesn't belong to this page.";
    case "notApproved":
      return "This browser isn't approved in DLOCK.";
    default:
      return String(error);
  }
}

function showEntries(dlock: Dlock, tabId: number, url: string, entries: Entry[]) {
  list.replaceChildren(
    ...entries.map((entry) => {
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.className = "entry";
      button.title = "Fill";
      const title = document.createElement("span");
      title.textContent = entry.title || "(no title)";
      const username = document.createElement("span");
      username.className = "username";
      username.textContent = entry.username;
      button.append(title, username);
      button.onclick = () => void fill(dlock, tabId, entry).catch(fail);
      item.append(button);
      if (entry.hasOtp) {
        const copy = document.createElement("button");
        copy.type = "button";
        copy.textContent = "Copy 2FA";
        copy.onclick = () => void copyCode(dlock, url, entry).catch(fail);
        item.append(copy);
      }
      return item;
    }),
  );
}

function fail(error: unknown) {
  const text = error instanceof Error ? error.message : String(error);
  // Chrome's message when the host isn't registered.
  show(
    text.includes("native messaging host not found")
      ? "DLOCK's browser helper isn't installed on this PC (run native-host\\install.ps1)."
      : text,
    "warning",
  );
}

async function main() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const kind = pageKind(tab?.url);
  if (!tab?.id || !tab.url || kind === "unsupported") {
    show("DLOCK fills logins on web pages only.");
    return;
  }
  const dlock = new Dlock();
  if (!(await pair(dlock))) return;
  await waitForUnlock(dlock);
  const answer = await dlock.send({ type: "matches", url: tab.url });
  if (answer.error) throw new Error(errorText(answer.error));
  const entries = answer.entries as Entry[];
  const host = pageHost(tab.url);
  if (entries.length === 0) {
    show(`No logins for ${host}.`);
    return;
  }
  if (kind === "insecure") {
    show(`${host} isn't encrypted (http): others on the network could read what you fill.`, "warning");
  } else {
    show(`Logins for ${host}:`);
  }
  showEntries(dlock, tab.id, tab.url, entries);
}

main().catch(fail);
