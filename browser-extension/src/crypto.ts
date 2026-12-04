// End-to-end encryption with the vykey app, the WebCrypto side of
// crates/vykey-bridge/src/crypto.rs:
//
//   key = HKDF-SHA256(ikm = X25519(client, app), salt = client_pub || app_pub,
//                     info = "vykey-bridge/1")
//   AES-256-GCM, random 12-byte nonce,
//   associated data = "vykey-bridge/1 to-app " / "… to-client " + client id
//
// The extension's private key is generated non-extractable and kept as a
// CryptoKey in IndexedDB: page scripts and other extensions cannot read it,
// and it never exists as bytes in JavaScript.

const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const HKDF_INFO = encoder.encode("vykey-bridge/1");

export type Direction = "to-app" | "to-client";

export function toBase64(bytes: ArrayBuffer | Uint8Array): string {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (const b of u8) s += String.fromCharCode(b);
  return btoa(s);
}

export function fromBase64(b64: string): Uint8Array<ArrayBuffer> {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/** A new key pair with a non-extractable private key. */
export async function generateKeyPair(): Promise<CryptoKeyPair> {
  return (await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair;
}

export async function exportPublic(key: CryptoKey): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await subtle.exportKey("raw", key));
}

/**
 * "1234 5678": the first 32 bits of SHA-256(client_pub || app_pub), as the
 * app shows them in its pairing dialog.
 */
export async function pairingCode(clientPub: Uint8Array, appPub: Uint8Array): Promise<string> {
  const digest = new DataView(await subtle.digest("SHA-256", concat(clientPub, appPub)));
  const n = digest.getUint32(0) % 100_000_000;
  const pad = (x: number) => String(x).padStart(4, "0");
  return `${pad(Math.floor(n / 10_000))} ${pad(n % 10_000)}`;
}

/** Encryption with the app for one paired client id. */
export class Session {
  private readonly key: CryptoKey;
  private readonly clientId: string;

  private constructor(key: CryptoKey, clientId: string) {
    this.key = key;
    this.clientId = clientId;
  }

  static async create(
    clientPrivate: CryptoKey,
    clientPub: Uint8Array,
    appPub: Uint8Array<ArrayBuffer>,
    clientId: string,
  ): Promise<Session> {
    const appKey = await subtle.importKey("raw", appPub, { name: "X25519" }, false, []);
    const shared = await subtle.deriveBits({ name: "X25519", public: appKey }, clientPrivate, 256);
    if (new Uint8Array(shared).every((b) => b === 0)) {
      throw new Error("invalid app key");
    }
    const ikm = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    const key = await subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: concat(clientPub, appPub), info: HKDF_INFO },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    return new Session(key, clientId);
  }

  private aad(dir: Direction): Uint8Array<ArrayBuffer> {
    return encoder.encode(`vykey-bridge/1 ${dir} ${this.clientId}`);
  }

  /** Encrypts with a given nonce (tests) or a random one. */
  async seal(
    dir: Direction,
    plain: Uint8Array<ArrayBuffer>,
    nonce: Uint8Array<ArrayBuffer> = crypto.getRandomValues(new Uint8Array(12)),
  ): Promise<{ nonce: string; data: string }> {
    const ct = await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: this.aad(dir) }, this.key, plain);
    return { nonce: toBase64(nonce), data: toBase64(ct) };
  }

  async open(dir: Direction, nonce: string, data: string): Promise<Uint8Array> {
    const plain = await subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64(nonce), additionalData: this.aad(dir) },
      this.key,
      fromBase64(data),
    );
    return new Uint8Array(plain);
  }
}
