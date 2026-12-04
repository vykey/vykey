// The WebCrypto side derives the same key as the Rust side: this vector is
// checked by `interop_vector` in crates/vykey-bridge/src/crypto.rs too.
import assert from "node:assert/strict";
import { test } from "node:test";

import { Session, exportPublic, fromBase64, pairingCode, toBase64 } from "./crypto.ts";

const APP_PUB = "e06Qm75//kTEZaIgA31gjuNYl9Me+XLwf3SJLLD3PxM=";
const CLIENT_PUB = "D6poTtKIZ7l/Smot7l34zpdOdrcBjj8iocTPJnhXDyA=";
const CIPHERTEXT = "yesXnwndT026WhJ9b7ulobU6NNRBBPiEO9mnNJ6urH4+qoxsoqZP";
const PAIRING_CODE = "2895 8067";

/** X25519 private key of 32 bytes `b`, as PKCS#8. */
async function privateKey(b: number): Promise<CryptoKey> {
  const der = new Uint8Array([
    ...Buffer.from("302e020100300506032b656e04220420", "hex"),
    ...new Uint8Array(32).fill(b),
  ]);
  return crypto.subtle.importKey("pkcs8", der, { name: "X25519" }, true, ["deriveBits"]);
}

async function publicOf(priv: CryptoKey): Promise<Uint8Array<ArrayBuffer>> {
  const jwk = await crypto.subtle.exportKey("jwk", priv);
  return new Uint8Array(Buffer.from(jwk.x ?? "", "base64url"));
}

test("same key, ciphertext and pairing code as Rust", async () => {
  const client = await privateKey(0x22);
  const clientPub = await publicOf(client);
  assert.equal(toBase64(clientPub), CLIENT_PUB);

  const session = await Session.create(client, clientPub, fromBase64(APP_PUB), "client-1");
  const sealed = await session.seal(
    "to-app",
    new TextEncoder().encode('{"id":1,"cmd":"status"}'),
    new Uint8Array(12).fill(0x33),
  );
  assert.equal(sealed.data, CIPHERTEXT);
  assert.equal(await pairingCode(clientPub, fromBase64(APP_PUB)), PAIRING_CODE);
});

test("direction and client id are bound", async () => {
  const client = await privateKey(0x22);
  const clientPub = await publicOf(client);
  const a = await Session.create(client, clientPub, fromBase64(APP_PUB), "client-1");
  const b = await Session.create(client, clientPub, fromBase64(APP_PUB), "client-2");
  const sealed = await a.seal("to-client", new TextEncoder().encode("x"));
  assert.deepEqual(await a.open("to-client", sealed.nonce, sealed.data), new TextEncoder().encode("x"));
  await assert.rejects(a.open("to-app", sealed.nonce, sealed.data));
  await assert.rejects(b.open("to-client", sealed.nonce, sealed.data));
});

test("generated keys export their public half only", async () => {
  const { generateKeyPair } = await import("./crypto.ts");
  const pair = await generateKeyPair();
  assert.equal((await exportPublic(pair.publicKey)).length, 32);
  assert.equal(pair.privateKey.extractable, false);
});
