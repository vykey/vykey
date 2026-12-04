// Background: the only part that talks to vykey. Routes requests of the
// content scripts, the inline menu, the popup and the pairing page.
//
// Which site a request is for always comes from the browser (the sender's
// frame URL or the tab URL), never from the page.

import { type BridgeState, api, stateOf } from "./api.ts";
import * as bridge from "./bridge.ts";
import type {
  ActionResult,
  LoginsResult,
  PairStartResult,
  PairWaitResult,
  ToBackground,
  ToContent,
  TotpResult,
} from "./messages.ts";

type Sender = chrome.runtime.MessageSender;

/** A frame an inline menu was opened for. */
interface MenuTarget {
  tabId: number;
  frameId: number;
  url: string;
}

/** Open menus by token; a token is handed only to the content script that
 * opened the menu and put into the menu's own URL. */
const menus = new Map<string, MenuTarget>();

function site(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

function originOf(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return "null";
  }
}

async function loginsFor(url: string): Promise<LoginsResult> {
  try {
    const st = await bridge.status();
    // Locked: say how it can be unlocked from here.
    if (st.locked) return { state: "locked", site: site(url), unlock: st.unlock };
    const found = await bridge.logins(url);
    return { state: "ok", logins: found.logins, vault: st.vault, site: site(url) };
  } catch (e) {
    if (stateOf(e) === "error") console.warn("vykey: logins failed", e);
    return { state: stateOf(e) as Exclude<BridgeState, "ok">, site: site(url) };
  }
}

function toFrame(tabId: number, frameId: number, msg: ToContent): Promise<unknown> {
  return api.tabs.sendMessage(tabId, msg, { frameId }).catch(() => undefined);
}

/** Fetches the credentials for `url` and hands them to that frame. */
async function fill(tabId: number, frameId: number, url: string, entry: string): Promise<ActionResult> {
  try {
    const c = await bridge.credentials(entry, url);
    await toFrame(tabId, frameId, { kind: "fill", origin: originOf(url), username: c.username, password: c.password });
    return { state: "ok" };
  } catch (e) {
    return { state: stateOf(e) };
  }
}

async function activeTab(): Promise<chrome.tabs.Tab | undefined> {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  return tab;
}

/** Whether `sender` is one of our pages at `paths` (not a content script,
 * whose URL is the web page's). Compared by path: the id in an extension
 * URL may differ between contexts (Chrome's dynamic ids), the sender id
 * may not. */
function fromPage(sender: Sender, ...paths: string[]): boolean {
  if (sender.id !== api.runtime.id || !sender.url) return false;
  try {
    const url = new URL(sender.url);
    return /^(chrome|moz)-extension:$/.test(url.protocol) && paths.includes(url.pathname);
  } catch {
    return false;
  }
}

const fromMenu = (sender: Sender) => fromPage(sender, "/menu.html");

/** The toolbar popup: our popup page, not inside any tab. */
const fromPopup = (sender: Sender) => fromPage(sender, "/popup.html") && sender.tab === undefined;

/** The menu's sender must be our menu page in the tab the menu is for. */
function menuTarget(token: string, sender: Sender): MenuTarget | undefined {
  const target = menus.get(token);
  if (!target) {
    console.warn("vykey: unknown menu token");
    return undefined;
  }
  if (sender.tab?.id !== target.tabId || !fromMenu(sender)) {
    console.warn("vykey: menu request from an unexpected sender", sender.url, sender.tab?.id);
    return undefined;
  }
  return target;
}

async function handle(msg: ToBackground, sender: Sender): Promise<unknown> {
  // Only our own content scripts and pages may ask.
  if (sender.id !== api.runtime.id) return undefined;
  switch (msg.kind) {
    case "menu-open": {
      if (sender.tab?.id === undefined || sender.frameId === undefined || !sender.url) return undefined;
      const token = crypto.randomUUID();
      menus.set(token, { tabId: sender.tab.id, frameId: sender.frameId, url: sender.url });
      return { token };
    }
    case "menu-logins": {
      const t = menuTarget(msg.token, sender);
      return t ? loginsFor(t.url) : { state: "error", site: "" };
    }
    case "menu-fill": {
      const t = menuTarget(msg.token, sender);
      if (!t) return { state: "error" };
      const result = await fill(t.tabId, t.frameId, t.url, msg.entry);
      if (result.state === "ok") {
        menus.delete(msg.token);
        await toFrame(t.tabId, t.frameId, { kind: "close-menu" });
      }
      return result;
    }
    case "menu-resize": {
      const t = menuTarget(msg.token, sender);
      if (t) await toFrame(t.tabId, t.frameId, { kind: "menu-height", height: msg.height });
      return undefined;
    }
    case "menu-close": {
      const t = menuTarget(msg.token, sender);
      if (t) {
        menus.delete(msg.token);
        await toFrame(t.tabId, t.frameId, { kind: "close-menu" });
      }
      return undefined;
    }
    case "shortcut-fill": {
      if (sender.tab?.id === undefined || sender.frameId === undefined || !sender.url) return undefined;
      const found = await loginsFor(sender.url);
      if (found.state !== "ok" || found.logins.length === 0) return { state: found.state };
      return fill(sender.tab.id, sender.frameId, sender.url, found.logins[0]!.id);
    }
    case "popup-logins": {
      const tab = await activeTab();
      return tab?.url ? loginsFor(tab.url) : { state: "not_found", site: "" };
    }
    case "popup-fill": {
      const tab = await activeTab();
      if (tab?.id === undefined || !tab.url) return { state: "not_found" };
      return fill(tab.id, 0, tab.url, msg.entry);
    }
    case "popup-totp": {
      const tab = await activeTab();
      if (!tab?.url) return { state: "not_found" } satisfies TotpResult;
      try {
        const t = await bridge.totp(msg.entry, tab.url);
        return { state: "ok", code: t.code, remaining: t.remaining } satisfies TotpResult;
      } catch (e) {
        return { state: stateOf(e) } as TotpResult;
      }
    }
    case "show-app":
      try {
        await bridge.showApp();
        return { state: "ok" } satisfies ActionResult;
      } catch (e) {
        return { state: stateOf(e) } satisfies ActionResult;
      }
    case "unlock-fingerprint":
      if (!fromPage(sender, "/menu.html", "/popup.html")) return { state: "error" } satisfies ActionResult;
      try {
        await bridge.unlockFingerprint();
        return { state: "ok" } satisfies ActionResult;
      } catch (e) {
        return { state: stateOf(e) } satisfies ActionResult;
      }
    case "unlock-password":
      // Only the toolbar popup may carry the master password: never the
      // menu inside a web page, never a content script.
      if (!fromPopup(sender)) return { state: "error" } satisfies ActionResult;
      try {
        await bridge.unlockPassword(msg.password);
        return { state: "ok" } satisfies ActionResult;
      } catch (e) {
        return { state: stateOf(e) } satisfies ActionResult;
      }
    case "open-pairing":
      await api.tabs.create({ url: api.runtime.getURL("pair.html") });
      return undefined;
    case "pair-start":
      try {
        return { state: "ok", code: await bridge.startPairing() } satisfies PairStartResult;
      } catch (e) {
        return { state: stateOf(e), detail: String(e) } as PairStartResult;
      }
    case "pair-wait":
      try {
        await bridge.waitPairing();
        return { state: "ok" } satisfies PairWaitResult;
      } catch (e) {
        if (e instanceof bridge.PairingRefused) return { state: e.code } satisfies PairWaitResult;
        return { state: stateOf(e) } as PairWaitResult;
      }
  }
}

api.runtime.onMessage.addListener((msg: ToBackground, sender, sendResponse) => {
  handle(msg, sender).then(sendResponse, () => sendResponse(undefined));
  return true;
});

// Menus of closed tabs.
api.tabs.onRemoved.addListener((tabId) => {
  for (const [token, t] of menus) if (t.tabId === tabId) menus.delete(token);
});

// Fill shortcut: the frame with the focused field asks back.
api.commands.onCommand.addListener(async (command) => {
  if (command !== "fill-login") return;
  const tab = await activeTab();
  if (tab?.id !== undefined) await api.tabs.sendMessage(tab.id, { kind: "shortcut" } satisfies ToContent).catch(() => {});
});

// First install: explain how to connect.
api.runtime.onInstalled.addListener((details) => {
  if (details.reason === "install") void api.tabs.create({ url: api.runtime.getURL("pair.html") });
});
