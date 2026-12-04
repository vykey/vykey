// The extension API with promises: Firefox's `browser`, else Chrome's
// `chrome` (Chromium MV3 returns promises too).

export const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

/** What every page of the extension may ask the background for. */
export type BridgeState =
  /** Answered. */
  | "ok"
  /** vykey is running but no vault is unlocked. */
  | "locked"
  /** This browser is not paired (or vykey forgot it). */
  | "not_paired"
  /** vykey is not running. */
  | "not_running"
  /** The browser extension is turned off in vykey's settings. */
  | "disabled"
  /** The native messaging host is not registered (setting never turned on). */
  | "no_host"
  /** No such login or it does not match the page. */
  | "not_found"
  /** Unlocking from the browser is off or impossible right now. */
  | "not_allowed"
  | "wrong_password"
  | "too_many_attempts"
  | "error";

export class BridgeError extends Error {
  readonly state: BridgeState;

  constructor(state: BridgeState, detail?: string) {
    super(detail ? `${state}: ${detail}` : state);
    this.state = state;
  }
}

export function stateOf(e: unknown): BridgeState {
  return e instanceof BridgeError ? e.state : "error";
}
