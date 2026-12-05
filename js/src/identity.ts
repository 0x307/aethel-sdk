// Generating an identity, signing with it, and projecting it.
//
// This is a thin surface. Every cryptographic operation happens inside the
// bundled component: this module sources entropy, converts types and calls
// across. If you are about to add an algorithm here, it belongs in aethel-core.
//
// Where the secret lives: in the component instance each Identity owns, never in
// JavaScript. The ML-DSA-65 signing key and the PLP master seed are derived
// inside the component from entropy this module supplies, and the only key
// material that comes back across the boundary is the public key. The entropy
// buffer and the projection randomness buffers created here are zeroed after use.

import { randomBytes, requireBytes, toBytes, type BytesLike } from "./bytes.js";
import { callComponent, newInstance } from "./component.js";
import { AethelError } from "./errors.js";
import { publicKeyToMultibase } from "./multibase.js";
import { Purpose } from "./purpose.js";
import type { Root } from "./generated/aethel_core.js";
import type {
  EphemeralProjection,
  MasterIdentity,
} from "./generated/interfaces/aethel-core-identity.js";

/** Minimum entropy accepted by the component's key derivation: 32 bytes. */
export const MIN_ENTROPY_BYTES = 32;
/** Minimum bytes of secret randomness required for one projection: 32. */
export const MIN_PROJECTION_RANDOMNESS_BYTES = 32;
/** Minimum key length for `exportSealed` and `openSealed`: 32 bytes. */
export const MIN_SEAL_KEY_BYTES = 32;
/** Coefficients in a projection's public vector: 1024. */
export const PROJECTION_COEFFICIENTS = 1024;

/**
 * A public, context-bound projection. Holds only the padded context tag, the
 * public per-projection salt and the public coefficients.
 */
export class Projection {
  readonly #inner: EphemeralProjection;

  /** @internal */
  constructor(inner: EphemeralProjection) {
    if (inner.publicB.length !== PROJECTION_COEFFICIENTS) {
      throw new AethelError(
        "unexpected-projection-rank",
        `the component returned a projection with ${inner.publicB.length} coefficients, ` +
          `expected ${PROJECTION_COEFFICIENTS}: this is not the parameter set this package bundles`,
      );
    }
    this.#inner = inner;
  }

  /** The core's padded 32-byte context tag. */
  tau(): Uint8Array {
    return this.#inner.tau.slice();
  }

  /** The public 32-byte salt that selects this projection's context matrix. */
  salt(): Uint8Array {
    return this.#inner.salt.slice();
  }

  /** The public projection coefficients. */
  publicB(): Uint32Array {
    return this.#inner.publicB.slice();
  }

  /**
   * Canonical core projection encoding: padded tau, salt, then the coefficients
   * as little-endian u32. This is not the `aethel-plp-1` form the verifier takes;
   * that is `ProvenProjection.projectionBytes()`.
   */
  toBytes(): Uint8Array {
    const { tau, salt, publicB } = this.#inner;
    const out = new Uint8Array(tau.length + salt.length + publicB.length * 4);
    out.set(tau, 0);
    out.set(salt, tau.length);
    const view = new DataView(out.buffer);
    const base = tau.length + salt.length;
    for (let i = 0; i < publicB.length; i++) view.setUint32(base + i * 4, publicB[i] as number, true);
    return out;
  }

  /** @internal */
  _component(): EphemeralProjection {
    return this.#inner;
  }
}

/**
 * A projection together with the ownership proof made for it, produced in one
 * call from one value of projection randomness. Hold the pair together: a proof
 * is computed against the projection's salted context matrix, so a proof made for
 * one projection does not verify against another, even of the same identity at
 * the same context.
 *
 * A verifying proof says the prover knew the PLP secret behind the projection.
 * It does not say who the prover is, does not bind the projection to an ML-DSA
 * public key, and carries no freshness: put a fresh challenge into the context
 * if "now" matters. Contexts longer than 32 bytes are truncated by the
 * component (aethel-core's K6 limitation), so hash a long context first, on
 * both sides.
 */
export class ProvenProjection {
  readonly #projection: Projection;
  readonly #projectionBytes: Uint8Array;
  readonly #proofBytes: Uint8Array;

  /** @internal */
  constructor(projection: Projection, projectionBytes: Uint8Array, proofBytes: Uint8Array) {
    this.#projection = projection;
    this.#projectionBytes = projectionBytes;
    this.#proofBytes = proofBytes;
  }

  /** The typed projection, for its public accessors. */
  projection(): Projection {
    return this.#projection;
  }

  /** The projection as `aethel-plp-1` wire bytes, encoded by the component. */
  projectionBytes(): Uint8Array {
    return this.#projectionBytes.slice();
  }

  /** The ownership proof as `aethel-plp-1` wire bytes. Valid only with `projectionBytes()`. */
  proofBytes(): Uint8Array {
    return this.#proofBytes.slice();
  }
}

type Handle = MasterIdentity;

const CONSTRUCT = Symbol("aethel.identity.construct");

/**
 * A post-quantum identity. The secret key material lives inside the component
 * instance this owns, never in JavaScript. Create one with `Identity.generate()`.
 */
export class Identity {
  #instance: Root | undefined;
  #handle: Handle | undefined;
  readonly #publicKey: Uint8Array;

  private constructor(token: symbol, instance: Root, handle: Handle) {
    if (token !== CONSTRUCT) throw new TypeError("use Identity.generate()");
    this.#instance = instance;
    this.#handle = handle;
    this.#publicKey = callComponent(() => handle.publicKey());
  }

  /** A new identity from 32 bytes of OS randomness (`crypto.getRandomValues`). */
  static generate(): Identity {
    const entropy = randomBytes(MIN_ENTROPY_BYTES);
    try {
      return Identity.fromEntropy(entropy);
    } finally {
      entropy.fill(0);
    }
  }

  /**
   * Derive an identity from caller-supplied entropy (at least 32 bytes). The
   * entropy is stretched inside the component, and the same entropy always
   * yields the same identity. The caller owns the buffer and should wipe it;
   * `generate()` does so for its own.
   */
  static fromEntropy(entropy: Uint8Array): Identity {
    const bytes = requireBytes(entropy, "entropy");
    const instance = newInstance();
    const handle = callComponent(() => instance.identity.MasterIdentity.generate(bytes));
    return new Identity(CONSTRUCT, instance, handle);
  }

  /**
   * Open an identity sealed by `exportSealed`, here or in the Rust SDK. `key` is
   * at least 32 bytes of high-entropy key material, not a password.
   */
  static openSealed(sealed: Uint8Array, key: Uint8Array): Identity {
    const s = requireBytes(sealed, "sealed");
    const k = requireBytes(key, "key");
    const instance = newInstance();
    const handle = callComponent(() => instance.identity.MasterIdentity.importSealed(s, k));
    return new Identity(CONSTRUCT, instance, handle);
  }

  #live(): { instance: Root; handle: Handle } {
    if (!this.#instance || !this.#handle) throw new AethelError("disposed", "this Identity was disposed");
    return { instance: this.#instance, handle: this.#handle };
  }

  /** The ML-DSA-65 public key (1952 bytes). Safe to publish. */
  publicKey(): Uint8Array {
    return this.#publicKey.slice();
  }

  /** The public key as a W3C Multikey string (base58btc, multicodec 0x1211). */
  publicKeyMultibase(): string {
    return publicKeyToMultibase(this.#publicKey);
  }

  /** Sign under the empty context. Prefer `signWithPurpose`. */
  sign(message: BytesLike): Uint8Array {
    const msg = toBytes(message, "message");
    const { handle } = this.#live();
    return callComponent(() => handle.sign(msg));
  }

  /** Sign under a registered purpose (FIPS 204 deterministic, purpose as the context string). */
  signWithPurpose(purpose: Purpose, message: BytesLike): Uint8Array {
    const ctx = Purpose.bytesOf(purpose);
    const msg = toBytes(message, "message");
    const { handle } = this.#live();
    return callComponent(() => handle.signWithPurpose(ctx, msg));
  }

  /**
   * Project this identity at a context, with fresh OS randomness. For a
   * projection you can prove, use `projectAndProveAt`.
   */
  projectAt(context: BytesLike): Projection {
    const randomness = randomBytes(MIN_PROJECTION_RANDOMNESS_BYTES);
    try {
      return this.projectAtWithRandomness(context, randomness);
    } finally {
      randomness.fill(0);
    }
  }

  /**
   * Project with caller-supplied randomness (at least 32 bytes of fresh, secret
   * entropy, distinct per projection). Reusing randomness for two projections of
   * one identity at one context reinstates the shared matrix the salt exists to
   * prevent. The caller owns, and should wipe, the buffer.
   */
  projectAtWithRandomness(context: BytesLike, randomness: Uint8Array): Projection {
    const ctx = toBytes(context, "context");
    const rnd = requireBytes(randomness, "randomness");
    const { handle } = this.#live();
    return new Projection(callComponent(() => handle.projectAtContext(ctx, rnd)));
  }

  /**
   * Project at a context and prove ownership of the projection, from ONE value
   * of fresh OS randomness used for both: the salt, and so the context matrix,
   * comes from it, and a proof built under different randomness verifies against
   * a different matrix and fails.
   */
  projectAndProveAt(context: BytesLike): ProvenProjection {
    const randomness = randomBytes(MIN_PROJECTION_RANDOMNESS_BYTES);
    try {
      return this.projectAndProveAtWithRandomness(context, randomness);
    } finally {
      randomness.fill(0);
    }
  }

  /** `projectAndProveAt` with caller-supplied randomness. See `projectAtWithRandomness`. */
  projectAndProveAtWithRandomness(context: BytesLike, randomness: Uint8Array): ProvenProjection {
    const ctx = toBytes(context, "context");
    const rnd = requireBytes(randomness, "randomness");
    const { instance, handle } = this.#live();
    return callComponent(() => {
      const projection = new Projection(handle.projectAtContext(ctx, rnd));
      const proof = handle.prove(ctx, rnd);
      return new ProvenProjection(
        projection,
        instance.identity.encodeProjection(projection._component()),
        instance.identity.encodeProof(proof),
      );
    });
  }

  /**
   * Seal this identity under `key` (at least 32 bytes of high-entropy key
   * material, not a password) so it can be stored and reopened with
   * `Identity.openSealed`. The result is encrypted by the component; it is still
   * sensitive, and the key must be kept apart from it.
   */
  exportSealed(key: Uint8Array): Uint8Array {
    const k = requireBytes(key, "key");
    const { handle } = this.#live();
    return callComponent(() => handle.exportSealed(k));
  }

  /** Drop the identity and stop the component instance that holds its secret. */
  dispose(): void {
    const instance = this.#instance;
    const handle = this.#handle;
    this.#instance = undefined;
    this.#handle = undefined;
    try {
      (handle as { [Symbol.dispose]?: () => void } | undefined)?.[Symbol.dispose]?.();
      instance?._util.stop();
    } catch {
      // The instance is unreachable from here either way.
    }
  }

  toString(): string {
    return `Identity(${this.publicKeyMultibase().slice(0, 12)}...)`;
  }

  toJSON(): { publicKey: string } {
    return { publicKey: this.publicKeyMultibase() };
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return `Identity { publicKey: ${this.publicKeyMultibase().slice(0, 12)}..., secret: <held in the component, never here> }`;
  }
}
