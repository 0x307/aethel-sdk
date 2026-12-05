import assert from "node:assert/strict";
import { test } from "node:test";
import { AethelError, Identity, Purpose, Verifier, verify, verifyWithPurpose } from "../dist/index.js";
import { ENTROPY_A, ENTROPY_B, enc } from "./helpers.mjs";

const login = () => Purpose.fromName("AUTH_LOGIN_V1");
const enrol = () => Purpose.fromName("AUTH_ENROL_V1");

test("a signature under a purpose verifies for that purpose, key and message", () => {
  const id = Identity.fromEntropy(ENTROPY_A);
  const sig = id.signWithPurpose(login(), "log me in");
  assert.equal(sig.length, 3309);
  assert.equal(verifyWithPurpose(id.publicKey(), login(), "log me in", sig), true);
});

test("a wrong purpose, message or key all fail, each beside a passing control", () => {
  const a = Identity.fromEntropy(ENTROPY_A);
  const b = Identity.fromEntropy(ENTROPY_B);
  const sig = a.signWithPurpose(login(), "log me in");
  assert.equal(verifyWithPurpose(a.publicKey(), login(), "log me in", sig), true, "control");

  assert.equal(verifyWithPurpose(a.publicKey(), enrol(), "log me in", sig), false, "wrong purpose");
  assert.equal(verifyWithPurpose(a.publicKey(), login(), "log me out", sig), false, "wrong message");
  assert.equal(verifyWithPurpose(b.publicKey(), login(), "log me in", sig), false, "wrong key");
  assert.equal(verify(a.publicKey(), "log me in", sig), false, "purpose signature under the empty context");

  const flipped = sig.slice();
  flipped[100] ^= 1;
  assert.equal(verifyWithPurpose(a.publicKey(), login(), "log me in", flipped), false, "one flipped bit");
});

test("plain sign and verify round trip, and do not verify under a purpose", () => {
  const id = Identity.fromEntropy(ENTROPY_A);
  const sig = id.sign("plain");
  assert.equal(verify(id.publicKey(), "plain", sig), true);
  assert.equal(verify(id.publicKey(), "plain!", sig), false);
  assert.equal(verifyWithPurpose(id.publicKey(), login(), "plain", sig), false);
});

test("the Verifier class answers the same as the free functions", () => {
  const verifier = new Verifier();
  const id = Identity.generate();
  const sig = id.signWithPurpose(login(), "m");
  assert.equal(verifier.verifyWithPurpose(id.publicKey(), login(), "m", sig), true);
  assert.equal(verifier.verifyWithPurpose(id.publicKey(), enrol(), "m", sig), false);
  assert.equal(verifier.verify(id.publicKey(), "m", id.sign("m")), true);
  assert.equal(verifier.verify(id.publicKey(), "n", id.sign("m")), false);
});

test("malformed input is an error, not a verdict", () => {
  const id = Identity.generate();
  let short;
  try {
    short = verify(new Uint8Array(3), "m", id.sign("m"));
  } catch (e) {
    assert.ok(e instanceof AethelError);
    short = false;
  }
  assert.equal(short, false, "a malformed key is never accepted");
  assert.throws(() => verify("not bytes", "m", id.sign("m")), TypeError);
  assert.throws(() => Identity.fromEntropy(new Uint8Array(8)), (e) => e instanceof AethelError && e.code === "invalid-input-length");
});

test("the purpose registry comes from the component and cannot be forged", () => {
  const names = Purpose.registered().map((p) => p.name);
  assert.ok(names.includes("AUTH_LOGIN_V1"));
  assert.equal(new Set(names).size, names.length);
  assert.equal(Purpose.fromName("AUTH_LOGIN_V1"), Purpose.registered().find((p) => p.name === "AUTH_LOGIN_V1"));
  assert.throws(() => Purpose.fromName("MINE_V1"), (e) => e instanceof AethelError && e.code === "unknown-purpose");
  assert.throws(() => new Purpose(Symbol("x"), "MINE", enc("mine/v1")), TypeError);
  const id = Identity.generate();
  assert.throws(() => id.signWithPurpose({ name: "MINE", bytes: () => enc("mine/v1") }, "m"), TypeError);
  assert.throws(() => id.signWithPurpose(enc("mine/v1"), "m"), TypeError);
});

test("the public key is a copy: callers cannot alter the identity's key", () => {
  const id = Identity.fromEntropy(ENTROPY_A);
  const pk = id.publicKey();
  pk.fill(0);
  assert.notDeepEqual(id.publicKey(), pk);
  const multibase = id.publicKeyMultibase();
  assert.ok(multibase.startsWith("z"));
});

test("a disposed identity refuses further use", () => {
  const id = Identity.generate();
  id.dispose();
  assert.throws(() => id.sign("m"), (e) => e instanceof AethelError && e.code === "disposed");
});
