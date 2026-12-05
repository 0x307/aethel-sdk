import assert from "node:assert/strict";
import { test } from "node:test";
import { Identity, Verifier, verifyProjectionProof } from "../dist/index.js";
import { ENTROPY_A, ENTROPY_B } from "./helpers.mjs";

const CONTEXT = "login-challenge-7";

const prove = (entropy, context = CONTEXT) => Identity.fromEntropy(entropy).projectAndProveAt(context);
const check = (p, context) => verifyProjectionProof(p.projectionBytes(), p.proofBytes(), context);

test("a proof verifies for its projection and context, through both entry points", () => {
  const proven = prove(ENTROPY_A);
  assert.equal(check(proven, CONTEXT), true);
  const verifier = new Verifier();
  assert.equal(verifier.verifyProjectionProof(proven.projectionBytes(), proven.proofBytes(), CONTEXT), true);
});

test("the typed projection matches the one the proof was made for", () => {
  const projection = prove(ENTROPY_A).projection();
  assert.equal(projection.publicB().length, 1024);
  assert.equal(projection.salt().length, 32);
  assert.equal(new TextDecoder().decode(projection.tau().slice(0, CONTEXT.length)), CONTEXT);
  assert.equal(projection.toBytes().length, 64 + 1024 * 4);
});

test("a proof fails at another context", () => {
  const proven = prove(ENTROPY_A);
  assert.equal(check(proven, CONTEXT), true, "control");
  assert.equal(check(proven, "login-challenge-8"), false);
  assert.equal(check(proven, ""), false);
});

test("a proof fails against another identity's projection, even at the same context", () => {
  const a = prove(ENTROPY_A);
  const b = prove(ENTROPY_B);
  assert.equal(check(a, CONTEXT), true, "control a");
  assert.equal(check(b, CONTEXT), true, "control b");
  assert.equal(verifyProjectionProof(b.projectionBytes(), a.proofBytes(), CONTEXT), false);
  assert.equal(verifyProjectionProof(a.projectionBytes(), b.proofBytes(), CONTEXT), false);
});

test("two projections of one identity at one context differ (fresh salt)", () => {
  const id = Identity.fromEntropy(ENTROPY_A);
  const first = id.projectAndProveAt(CONTEXT);
  const second = id.projectAndProveAt(CONTEXT);
  assert.notDeepEqual(first.projection().salt(), second.projection().salt());
  assert.equal(verifyProjectionProof(first.projectionBytes(), second.proofBytes(), CONTEXT), false, "proof belongs to its own projection");
  assert.equal(check(first, CONTEXT), true);
  assert.equal(check(second, CONTEXT), true);
});

test("a corrupted proof is refused", () => {
  const proven = prove(ENTROPY_A);
  const proof = proven.proofBytes();
  proof[proof.length >> 1] ^= 1;
  let verdict;
  try {
    verdict = verifyProjectionProof(proven.projectionBytes(), proof, CONTEXT);
  } catch {
    verdict = false;
  }
  assert.equal(verdict, false);
  assert.throws(() => verifyProjectionProof(new Uint8Array(4), proven.proofBytes(), CONTEXT));
});
