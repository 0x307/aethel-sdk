// Values made by the Rust SDK (js/interop/rust, run with cargo), verified here,
// and the same values rebuilt here from the same public test inputs. The
// fixture is public test data: fixed entropy and fixed randomness.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  Identity,
  Purpose,
  publicKeyFromMultibase,
  verify,
  verifyProjectionProof,
  verifyWithPurpose,
} from "../dist/index.js";
import { enc, hex, readFixture, unhex } from "./helpers.mjs";

const rust = readFixture("rust-made.txt");
const publicKey = unhex(rust.public_key);
const message = unhex(rust.message);
const context = unhex(rust.context);
const purpose = Purpose.fromName(rust.purpose);

test("a Rust public key, signature and purpose signature verify in JS", () => {
  assert.equal(verify(publicKey, message, unhex(rust.signature)), true);
  assert.equal(verifyWithPurpose(publicKey, purpose, message, unhex(rust.purpose_signature)), true);
  // Negative controls on the same material.
  assert.equal(verify(publicKey, enc("other"), unhex(rust.signature)), false);
  assert.equal(verify(publicKey, message, unhex(rust.purpose_signature)), false);
  assert.equal(verifyWithPurpose(publicKey, Purpose.fromName("AUTH_ENROL_V1"), message, unhex(rust.purpose_signature)), false);
});

test("a Rust projection and proof verify in JS, at their context only", () => {
  const projection = unhex(rust.projection);
  const proof = unhex(rust.proof);
  assert.equal(verifyProjectionProof(projection, proof, context), true);
  assert.equal(verifyProjectionProof(projection, proof, "another-context"), false);
});

test("the Rust Multikey string decodes to the Rust public key", () => {
  assert.deepEqual(publicKeyFromMultibase(rust.multibase), publicKey);
  assert.throws(() => publicKeyFromMultibase("y" + rust.multibase.slice(1)));
  assert.throws(() => publicKeyFromMultibase(rust.multibase.slice(0, -2)));
});

test("JS rebuilds the Rust values byte for byte from the same public inputs", () => {
  const id = Identity.fromEntropy(enc("public test entropy, rust side!!"));
  assert.equal(hex(id.publicKey()), rust.public_key);
  assert.equal(id.publicKeyMultibase(), rust.multibase);
  assert.equal(hex(id.sign(message)), rust.signature);
  assert.equal(hex(id.signWithPurpose(purpose, message)), rust.purpose_signature);
  const proven = id.projectAndProveAtWithRandomness(context, enc("public test randomness, rust one"));
  assert.equal(hex(proven.projectionBytes()), rust.projection);
  assert.equal(hex(proven.proofBytes()), rust.proof);
});

test("the multikey matches the SDK's historical fixture and the Rust sealed fixture opens", () => {
  const historical = readFileSync(new URL("../../tests/fixtures/historical-ml-dsa-65.multikey", import.meta.url), "utf8").trim();
  assert.equal(Identity.fromEntropy(enc("deterministic entropy for tests!")).publicKeyMultibase(), historical);

  const sealed = readFileSync(new URL("../../tests/fixtures/sealed-identity.bin", import.meta.url));
  const opened = Identity.openSealed(new Uint8Array(sealed), enc("aethel-sdk sealing fixture key!!"));
  const sig = opened.signWithPurpose(purpose, "from a sealed Rust identity");
  assert.equal(verifyWithPurpose(opened.publicKey(), purpose, "from a sealed Rust identity", sig), true);
});
