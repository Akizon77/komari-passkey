import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createContext, runInContext } from "node:vm";
import { generateKeyPairSync, sign, webcrypto } from "node:crypto";
import test from "node:test";

const require = createRequire(import.meta.url);
const source = readFileSync(new URL("../src/webauthn-core.cjs", import.meta.url), "utf8");
const boundary = source.search(/const \{\r?\n  generateAuthenticationOptions,/);
assert.ok(boundary > 0, "WebAuthn import boundary must exist");
const bootstrap = source.slice(0, boundary);
function boot(globals = {}) {
  const context = createContext({ Buffer, require, console, ...globals });
  runInContext(bootstrap, context);
  return context;
}

test("missing APIs are installed without a Node engine/version marker", async () => {
  const c = boot();
  assert.equal(runInContext("typeof TextEncoder + typeof TextDecoder", c), "functionfunction");
  assert.equal(runInContext('new TextDecoder().decode(new TextEncoder().encode("通行密钥"))', c), "通行密钥");
  const crypto = c.crypto;
  const array = new Uint8Array(32);
  assert.equal(crypto.getRandomValues(array), array);
  assert.ok(array.some((n) => n !== 0));
  const digest = await crypto.subtle.digest("SHA-256", Buffer.from("abc"));
  assert.equal(Buffer.from(digest).toString("hex"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const key = await crypto.subtle.importKey("jwk", publicKey.export({ format: "jwk" }), { name: "ECDSA", namedCurve: "P-256" });
  const data = Buffer.from("passkey compatibility");
  const signature = sign("sha256", data, { key: privateKey, dsaEncoding: "ieee-p1363" });
  assert.equal(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, data), true);
  assert.equal(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, Buffer.from("tampered")), false);
});

test("complete native APIs are preserved", () => {
  class Encoder {}
  class Decoder {}
  const c = boot({ crypto: webcrypto, TextEncoder: Encoder, TextDecoder: Decoder });
  assert.equal(c.crypto, webcrypto);
  assert.equal(c.TextEncoder, Encoder);
  assert.equal(c.TextDecoder, Decoder);
});

test("partial crypto keeps native random receiver and uses a coherent subtle fallback", async () => {
  const originalDigest = () => { throw new Error("partial native subtle must not be mixed with fallback keys"); };
  const original = Object.freeze({
    getRandomValues(array) { assert.equal(this, original); array.fill(7); return array; },
    subtle: Object.freeze({ digest: originalDigest }),
  });
  const c = boot({ crypto: original, TextEncoder: class Encoder {} });
  assert.notEqual(c.crypto, original);
  assert.equal(original.subtle.digest, originalDigest);
  const a = new Uint8Array(4);
  c.crypto.getRandomValues(a);
  assert.deepEqual([...a], [7, 7, 7, 7]);
  assert.equal((await c.crypto.subtle.digest("SHA-256", a)).byteLength, 32);
  assert.equal(typeof c.TextDecoder, "function");
});

test("native subtle remains intact when only random is missing", () => {
  const subtle = Object.freeze({ digest() {}, importKey() {}, verify() {} });
  const c = boot({ crypto: Object.freeze({ subtle }) });
  assert.equal(c.crypto.subtle, subtle);
  assert.equal(typeof c.crypto.getRandomValues, "function");
});
