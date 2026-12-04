// Messages between the parts of the extension. Only the background talks to
// vykey; content scripts never see a login they did not ask to fill, and
// the menu and popup are extension pages the web page cannot read.

import type { BridgeState } from "./api.ts";
import type { Login, UnlockOptions } from "./protocol.ts";

/** Content script, menu, popup and pairing page → background. */
export type ToBackground =
  /** Content script: the user clicked the field icon; returns a menu token. */
  | { kind: "menu-open" }
  /** Content script: the fill shortcut in this frame. */
  | { kind: "shortcut-fill" }
  /** Menu: logins for the frame that opened it. */
  | { kind: "menu-logins"; token: string }
  | { kind: "menu-fill"; token: string; entry: string }
  | { kind: "menu-resize"; token: string; height: number }
  | { kind: "menu-close"; token: string }
  /** Popup: logins for the active tab. */
  | { kind: "popup-logins" }
  | { kind: "popup-fill"; entry: string }
  | { kind: "popup-totp"; entry: string }
  /** Bring vykey to the front (to unlock it). */
  | { kind: "show-app" }
  /** Menu or popup: start vykey's fingerprint check. */
  | { kind: "unlock-fingerprint" }
  /** Popup only: unlock with the master password. */
  | { kind: "unlock-password"; password: string }
  /** Open the pairing page. */
  | { kind: "open-pairing" }
  /** Pairing page: start, returns the code; then wait for the answer. */
  | { kind: "pair-start" }
  | { kind: "pair-wait" };

/** Background → content script of one frame. */
export type ToContent =
  | { kind: "fill"; origin: string; username: string; password: string }
  | { kind: "menu-height"; height: number }
  | { kind: "close-menu" }
  /** The fill shortcut was pressed; the focused frame answers. */
  | { kind: "shortcut" };

export type LoginsResult =
  | { state: "ok"; logins: Login[]; vault: string | null; site: string }
  | { state: Exclude<BridgeState, "ok">; site: string; unlock?: UnlockOptions };

export type ActionResult = { state: BridgeState };

export type TotpResult = { state: "ok"; code: string; remaining: number } | { state: Exclude<BridgeState, "ok"> };

export type PairStartResult = { state: "ok"; code: string } | { state: Exclude<BridgeState, "ok">; detail?: string };

export type PairWaitResult = { state: "ok" } | { state: "denied" | "busy" | Exclude<BridgeState, "ok"> };
