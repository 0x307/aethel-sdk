import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { inspect } from "node:util";
import { test } from "node:test";
import { Identity } from "../dist/index.js";
import { ENTROPY_A, hex } from "./helpers.mjs";

/** Capture every buffer the SDK asks OS randomness for. */
function captureRandomness(fn) {
  const original = webcrypto.getRandomValues;
  const buffers = [];
  webcrypto.getRandomValues = function (array) {
    const result = original.call(webcrypto, array);
    buffers.push({ array, copy: array.slice() });
    return result;
  };
  try {
    fn();
  } finally {
    webcrypto.getRandomValues = original;
  }
  return buffers;
}

test("randomness buffers are zeroed after use (generate, project, prove)", () => {
  const id = Identity.fromEntropy(ENTROPY_A);
  const captured = captureRandomness(() => {
    Identity.generate();
    id.projectAt("ctx");
    id.projectAndProveAt("ctx");
  });
  assert.equal(captured.length, 3);
  for (const { array, copy } of captured) {
    assert.ok(copy.some((b) => b !== 0), "control: the buffer held random bytes when it was filled");
    assert.ok(array.every((b) => b === 0), "buffer was not zeroed");
  }
});

test("projectAndProveAt uses one randomness value for the projection and the proof", () => {
  // The same fixed randomness gives byte-identical output, so a proof can only
  // verify if the projection and the proof were made from one value.
  const id = Identity.fromEntropy(ENTROPY_A);
  const randomness = new Uint8Array(32).fill(7);
  const one = id.projectAndProveAtWithRandomness("ctx", randomness);
  const two = id.projectAndProveAtWithRandomness("ctx", randomness);
  assert.equal(hex(one.projectionBytes()), hex(two.projectionBytes()));
  assert.equal(hex(one.proofBytes()), hex(two.proofBytes()));
});

test("an identity never exposes or prints secret material", () => {
  const id = Identity.fromEntropy(ENTROPY_A);
  const shown = [inspect(id, { showHidden: true, depth: 5 }), JSON.stringify(id), String(id)].join("\n");
  assert.ok(!shown.includes(hex(ENTROPY_A)));
  assert.ok(!shown.includes(new TextDecoder().decode(ENTROPY_A)));
  assert.deepEqual(Object.keys(id), [], "no enumerable own fields");
  for (const name of Object.getOwnPropertyNames(Object.getPrototypeOf(id))) {
    assert.ok(!/secret|seed|private/i.test(name) || name === "constructor", `suspicious member ${name}`);
  }
});

test("sealed identities round trip, and open with the right key only", () => {
  const key = new TextEncoder().encode("a sealing key of thirty-two byte");
  const id = Identity.fromEntropy(ENTROPY_A);
  const sealed = id.exportSealed(key);
  const reopened = Identity.openSealed(sealed, key);
  assert.deepEqual(reopened.publicKey(), id.publicKey());
  const wrong = new TextEncoder().encode("a different sealing key, 32 byte");
  assert.throws(() => Identity.openSealed(sealed, wrong));
});
