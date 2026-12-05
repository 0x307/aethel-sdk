import { webcrypto } from "node:crypto";

/** Bytes, or a string that is encoded as UTF-8. */
export type BytesLike = Uint8Array | string;

const encoder = new TextEncoder();

/** Coerce a message or context to bytes. Strings are UTF-8. */
export function toBytes(value: BytesLike, name: string): Uint8Array {
  if (typeof value === "string") return encoder.encode(value);
  if (value instanceof Uint8Array) return value;
  throw new TypeError(`${name} must be a Uint8Array or a string`);
}

/** Require raw bytes, with no string coercion (keys, signatures, proofs). */
export function requireBytes(value: Uint8Array, name: string): Uint8Array {
  if (!(value instanceof Uint8Array)) throw new TypeError(`${name} must be a Uint8Array`);
  return value;
}

/** Fresh OS randomness from `crypto.getRandomValues`. The caller zeroes it. */
export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  webcrypto.getRandomValues(out);
  return out;
}
