// Verification, and the purpose registry. Public material only: nothing here
// holds a secret. Mirrors the Rust SDK's verifier.rs and the free functions in
// identity.rs.

import { requireBytes, toBytes, type BytesLike } from "./bytes.js";
import { callComponent, newInstance } from "./component.js";
import { AethelError } from "./errors.js";
import { Purpose, listRegisteredPurposes } from "./purpose.js";
import type { Root } from "./generated/aethel_core.js";

/**
 * A verifier that owns its component instance.
 *
 * Construct once and hold it. Every method has the Rust SDK's contract: `false`
 * for a well-formed signature or proof that does not verify, and a thrown
 * `AethelError` only when the input could not be processed at all.
 */
export class Verifier {
  #instance: Root | undefined;

  /** Check the bundled component and instantiate it. Throws `IntegrityError`. */
  constructor() {
    this.#instance = newInstance();
  }

  #identity(): Root["aethel:core/identity@0.1.0"] {
    // A trap poisons a component instance, so one is replaced rather than reused.
    this.#instance ??= newInstance();
    return this.#instance.identity;
  }

  #run<T>(fn: (identity: Root["aethel:core/identity@0.1.0"]) => T): T {
    try {
      return callComponent(() => fn(this.#identity()));
    } catch (error) {
      if (!(error instanceof AethelError)) this.#instance = undefined;
      throw error;
    }
  }

  /** The registry, read from the component. */
  registeredPurposes(): readonly Purpose[] {
    return listRegisteredPurposes(this.#run((identity) => identity.registeredPurposes()));
  }

  /** Verify an ML-DSA-65 signature made with plain `sign` (the empty context). */
  verify(publicKey: Uint8Array, message: BytesLike, signature: Uint8Array): boolean {
    const pk = requireBytes(publicKey, "publicKey");
    const msg = toBytes(message, "message");
    const sig = requireBytes(signature, "signature");
    return this.#run((identity) => identity.verifySignature(pk, msg, sig));
  }

  /** Verify a signature made under `purpose`. */
  verifyWithPurpose(
    publicKey: Uint8Array,
    purpose: Purpose,
    message: BytesLike,
    signature: Uint8Array,
  ): boolean {
    const pk = requireBytes(publicKey, "publicKey");
    const bytes = Purpose.bytesOf(purpose);
    const msg = toBytes(message, "message");
    const sig = requireBytes(signature, "signature");
    return this.#run((identity) => identity.verifySignatureWithPurpose(pk, bytes, msg, sig));
  }

  /**
   * Verify an ownership proof against a projection, for a context. Takes the
   * `aethel-plp-2` wire bytes `ProvenProjection` produces.
   */
  verifyProjectionProof(projection: Uint8Array, proof: Uint8Array, context: BytesLike): boolean {
    const p = requireBytes(projection, "projection");
    const z = requireBytes(proof, "proof");
    const ctx = toBytes(context, "context");
    return this.#run((identity) => identity.plpVerifyBytes(p, z, ctx));
  }
}

let shared: Verifier | undefined;

/** The process-wide verifier the free functions use, created on first use. */
export function sharedVerifier(): Verifier {
  shared ??= new Verifier();
  return shared;
}

/** Verify a plain (empty-context) signature. */
export function verify(publicKey: Uint8Array, message: BytesLike, signature: Uint8Array): boolean {
  return sharedVerifier().verify(publicKey, message, signature);
}

/** Verify a signature made under a registered purpose. */
export function verifyWithPurpose(
  publicKey: Uint8Array,
  purpose: Purpose,
  message: BytesLike,
  signature: Uint8Array,
): boolean {
  return sharedVerifier().verifyWithPurpose(publicKey, purpose, message, signature);
}

/** Verify a projection and its ownership proof for a context. */
export function verifyProjectionProof(
  projection: Uint8Array,
  proof: Uint8Array,
  context: BytesLike,
): boolean {
  return sharedVerifier().verifyProjectionProof(projection, proof, context);
}
