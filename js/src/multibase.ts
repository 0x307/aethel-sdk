// W3C Multikey encoding of an ML-DSA-65 public key: the multicodec code 0x1211
// as an unsigned varint, then the raw key, base58btc with the multibase prefix
// "z". This is an encoding, not cryptography. It matches pqc-sig's
// SigPublicKey::to_multibase, which the Rust SDK uses.

import { AethelError } from "./errors.js";

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/** 0x1211 as unsigned LEB128. Written out, not computed. */
const ML_DSA_65_PREFIX = [0x91, 0x24];

/** Length in bytes of an ML-DSA-65 public key. */
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;

function base58Encode(bytes: Uint8Array): string {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  const digits: number[] = [];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i] as number;
    for (let j = 0; j < digits.length; j++) {
      carry += (digits[j] as number) << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = "1".repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) out += ALPHABET[digits[i] as number];
  return out;
}

function base58Decode(text: string): Uint8Array {
  let zeros = 0;
  while (zeros < text.length && text[zeros] === "1") zeros++;
  const bytes: number[] = [];
  for (let i = zeros; i < text.length; i++) {
    const value = ALPHABET.indexOf(text[i] as string);
    if (value < 0) throw new AethelError("invalid-public-key", "multibase: not base58btc");
    let carry = value;
    for (let j = 0; j < bytes.length; j++) {
      carry += (bytes[j] as number) * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  const out = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[zeros + i] = bytes[bytes.length - 1 - i] as number;
  return out;
}

/** Encode a raw ML-DSA-65 public key as a Multikey string. */
export function publicKeyToMultibase(publicKey: Uint8Array): string {
  const prefixed = new Uint8Array(ML_DSA_65_PREFIX.length + publicKey.length);
  prefixed.set(ML_DSA_65_PREFIX, 0);
  prefixed.set(publicKey, ML_DSA_65_PREFIX.length);
  return "z" + base58Encode(prefixed);
}

/**
 * Decode a Multikey string to the raw ML-DSA-65 public key. Rejects a string
 * that is not base58btc, has another multicodec code, or the wrong key length.
 */
export function publicKeyFromMultibase(multibase: string): Uint8Array {
  if (typeof multibase !== "string") throw new TypeError("multibase must be a string");
  if (!multibase.startsWith("z")) {
    throw new AethelError("invalid-public-key", "multibase must start with 'z' (base58btc)");
  }
  const decoded = base58Decode(multibase.slice(1));
  if (decoded[0] !== ML_DSA_65_PREFIX[0] || decoded[1] !== ML_DSA_65_PREFIX[1]) {
    throw new AethelError("invalid-public-key", "multicodec code is not ML-DSA-65 (0x1211)");
  }
  const key = decoded.slice(ML_DSA_65_PREFIX.length);
  if (key.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new AethelError("invalid-public-key", "wrong public-key length");
  }
  return key;
}
