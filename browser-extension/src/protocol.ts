// Messages between the extension and the vykey app; mirror of
// crates/vykey-bridge/src/protocol.rs. Outer messages are clear text; every
// request and answer with data travels inside `enc`.

export const HOST_NAME = "io.github.vykey.bridge";
export const PROTOCOL_VERSION = 1;

export type ClientMessage =
  | { type: "hello" }
  | { type: "pair"; client_key: string; name: string }
  | { type: "enc"; client_id: string; nonce: string; data: string };

export type ErrorCode = "not_running" | "disabled" | "not_paired" | "denied" | "busy" | "bad_request";

export type AppMessage =
  | { type: "hello"; protocol: number; app_key: string }
  | { type: "paired"; client_id: string }
  | { type: "enc"; nonce: string; data: string }
  | { type: "error"; code: ErrorCode };

export type Command =
  | { cmd: "status" }
  | { cmd: "show" }
  | { cmd: "logins"; url: string }
  | { cmd: "fill"; entry: string; url: string }
  | { cmd: "totp"; entry: string; url: string }
  | { cmd: "unlock_fingerprint" }
  | { cmd: "unlock_password"; password: string };

export type Request = { id: number } & Command;

export type RequestError =
  | "locked"
  | "not_found"
  | "failed"
  | "not_allowed"
  | "wrong_password"
  | "too_many_attempts";

export interface Login {
  id: string;
  title: string;
  username: string;
  has_totp: boolean;
}

/** How the extension may unlock the app. */
export interface UnlockOptions {
  /** Vault on the app's unlock screen. */
  vault: string;
  /** A finger can open it now. */
  fingerprint: boolean;
  /** The user allows its master password in the popup. */
  password: boolean;
}

export interface StatusReply {
  locked: boolean;
  vault: string | null;
  /** While locked. */
  unlock?: UnlockOptions;
}

export interface LoginsReply {
  logins: Login[];
}

export interface CredentialsReply {
  username: string;
  password: string;
}

export interface TotpReply {
  code: string;
  remaining: number;
}

export type Response = { id: number } & ({ ok: unknown } | { error: RequestError });
