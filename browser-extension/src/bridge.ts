// The background's connection to vykey: native messaging to vykey-proxy,
// pairing, and encrypted requests. Used only by the background script.

import { BridgeError, api } from "./api.ts";
import { Session, exportPublic, fromBase64, generateKeyPair, pairingCode, toBase64 } from "./crypto.ts";
import {
  type AppMessage,
  type ClientMessage,
  type Command,
  type CredentialsReply,
  type ErrorCode,
  HOST_NAME,
  type LoginsReply,
  PROTOCOL_VERSION,
  type Response,
  type StatusReply,
  type TotpReply,
} from "./protocol.ts";

/** Disconnect from the host after this long without requests. */
const IDLE_MS = 60_000;

/** One native messaging port. The app answers in order, so replies are
 * matched to requests first in, first out. */
class Link {
  private port: chrome.runtime.Port | null = null;
  private waiting: Array<{ resolve: (m: AppMessage) => void; reject: (e: unknown) => void }> = [];
  private idle: ReturnType<typeof setTimeout> | undefined;

  send(msg: ClientMessage): Promise<AppMessage> {
    const port = this.connect();
    clearTimeout(this.idle);
    return new Promise<AppMessage>((resolve, reject) => {
      this.waiting.push({ resolve, reject });
      port.postMessage(msg);
    }).finally(() => {
      if (this.waiting.length === 0) {
        clearTimeout(this.idle);
        this.idle = setTimeout(() => this.close(), IDLE_MS);
      }
    });
  }

  private connect(): chrome.runtime.Port {
    if (this.port) return this.port;
    const port = api.runtime.connectNative(HOST_NAME);
    port.onMessage.addListener((m: AppMessage) => this.waiting.shift()?.resolve(m));
    port.onDisconnect.addListener((p) => {
      // Chrome reports why in runtime.lastError, Firefox in port.error.
      const why = api.runtime.lastError?.message ?? (p as { error?: { message?: string } }).error?.message ?? "";
      this.fail(/not found|no such native application|not registered/i.test(why) ? "no_host" : "not_running", why);
    });
    this.port = port;
    return port;
  }

  private fail(state: "no_host" | "not_running", detail: string): void {
    this.port = null;
    for (const w of this.waiting.splice(0)) w.reject(new BridgeError(state, detail));
  }

  close(): void {
    clearTimeout(this.idle);
    const port = this.port;
    this.port = null;
    port?.disconnect();
    for (const w of this.waiting.splice(0)) w.reject(new BridgeError("not_running", "closed"));
  }
}

// ---- stored state ----

interface Pairing {
  clientId: string;
  /** The app's public key, base64. */
  appKey: string;
}

const DB_NAME = "vykey";
const STORE = "keys";

function idb<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(DB_NAME, 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const req = run(db.transaction(STORE, mode).objectStore(STORE));
      req.onsuccess = () => {
        resolve(req.result);
        db.close();
      };
      req.onerror = () => {
        reject(req.error);
        db.close();
      };
    };
  });
}

/** The extension's key pair; created once, private key non-extractable. */
async function keyPair(): Promise<CryptoKeyPair> {
  const stored = await idb<CryptoKeyPair | undefined>("readonly", (s) => s.get("client"));
  if (stored) return stored;
  const pair = await generateKeyPair();
  await idb("readwrite", (s) => s.put(pair, "client"));
  return pair;
}

async function loadPairing(): Promise<Pairing | null> {
  const { pairing } = await api.storage.local.get("pairing");
  return (pairing as Pairing | undefined) ?? null;
}

async function forgetPairing(): Promise<void> {
  session = null;
  await api.storage.local.remove("pairing");
}

// ---- requests ----

const link = new Link();
let session: { clientId: string; session: Session } | null = null;
let nextId = 1;

function failure(code: ErrorCode): BridgeError {
  switch (code) {
    case "not_running":
    case "disabled":
    case "not_paired":
      return new BridgeError(code);
    default:
      return new BridgeError("error", code);
  }
}

async function currentSession(): Promise<{ clientId: string; session: Session }> {
  const pairing = await loadPairing();
  if (!pairing) throw new BridgeError("not_paired");
  if (session?.clientId === pairing.clientId) return session;
  const keys = await keyPair();
  const s = await Session.create(
    keys.privateKey,
    await exportPublic(keys.publicKey),
    fromBase64(pairing.appKey),
    pairing.clientId,
  );
  session = { clientId: pairing.clientId, session: s };
  return session;
}

async function request<T>(command: Command): Promise<T> {
  const { clientId, session: s } = await currentSession();
  const id = nextId++;
  const sealed = await s.seal("to-app", new TextEncoder().encode(JSON.stringify({ id, ...command })));
  const reply = await link.send({ type: "enc", client_id: clientId, ...sealed });
  if (reply.type === "error") {
    if (reply.code === "not_paired") await forgetPairing();
    throw failure(reply.code);
  }
  if (reply.type !== "enc") throw new BridgeError("error", `unexpected ${reply.type}`);
  let plain: Uint8Array;
  try {
    plain = await s.open("to-client", reply.nonce, reply.data);
  } catch {
    // The app has another key now (its state was reset): pair again.
    await forgetPairing();
    throw new BridgeError("not_paired");
  }
  const response = JSON.parse(new TextDecoder().decode(plain)) as Response;
  if (response.id !== id) throw new BridgeError("error", "reply to another request");
  if ("error" in response) {
    throw new BridgeError(response.error === "failed" ? "error" : response.error);
  }
  return response.ok as T;
}

export const status = () => request<StatusReply>({ cmd: "status" });
export const showApp = () => request<object>({ cmd: "show" });
export const logins = (url: string) => request<LoginsReply>({ cmd: "logins", url });
export const credentials = (entry: string, url: string) => request<CredentialsReply>({ cmd: "fill", entry, url });
export const totp = (entry: string, url: string) => request<TotpReply>({ cmd: "totp", entry, url });
export const unlockFingerprint = () => request<object>({ cmd: "unlock_fingerprint" });
export const unlockPassword = (password: string) => request<object>({ cmd: "unlock_password", password });

// ---- pairing ----

/** Shown in vykey's pairing dialog. */
function browserName(): string {
  const brands = (navigator as { userAgentData?: { brands?: { brand: string }[] } }).userAgentData?.brands ?? [];
  const names = brands.map((b) => b.brand);
  for (const known of ["Microsoft Edge", "Brave", "Opera", "Vivaldi", "Google Chrome", "Chromium"]) {
    if (names.includes(known)) return known;
  }
  if (/Firefox\//.test(navigator.userAgent)) return "Firefox";
  return "Browser";
}

/** The user declined the pairing in vykey, or another dialog was open. */
export class PairingRefused extends Error {
  readonly code: "denied" | "busy";

  constructor(code: "denied" | "busy") {
    super(code);
    this.code = code;
  }
}

let pairing: Promise<void> | null = null;

/** Starts pairing: returns the code to compare; [`waitPairing`] gives the
 * user's answer. Waits on its own port, as the dialog may stay open long. */
export async function startPairing(): Promise<string> {
  const hello = await link.send({ type: "hello" });
  if (hello.type === "error") throw failure(hello.code);
  if (hello.type !== "hello") throw new BridgeError("error", `unexpected ${hello.type}`);
  if (hello.protocol !== PROTOCOL_VERSION) throw new BridgeError("error", `protocol ${hello.protocol}`);
  const keys = await keyPair();
  const clientPub = await exportPublic(keys.publicKey);
  const code = await pairingCode(clientPub, fromBase64(hello.app_key));
  const own = new Link();
  pairing = own
    .send({ type: "pair", client_key: toBase64(clientPub), name: browserName() })
    .then(async (reply) => {
      if (reply.type === "paired") {
        session = null;
        await api.storage.local.set({ pairing: { clientId: reply.client_id, appKey: hello.app_key } });
        return;
      }
      if (reply.type === "error") {
        throw reply.code === "denied" || reply.code === "busy" ? new PairingRefused(reply.code) : failure(reply.code);
      }
      throw new BridgeError("error", `unexpected ${reply.type}`);
    })
    .finally(() => own.close());
  // Keep an unobserved rejection from being reported before waitPairing.
  pairing.catch(() => {});
  return code;
}

export async function waitPairing(): Promise<void> {
  if (!pairing) throw new BridgeError("error", "no pairing in progress");
  await pairing;
}
