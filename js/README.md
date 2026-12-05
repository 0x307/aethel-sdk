# @0x307/aethel-sdk

JavaScript and TypeScript SDK for aethel: post-quantum identity (ML-DSA-65),
purpose-bound signing, context projections and ownership proofs. It is a thin
wrapper over the same pinned `aethel:core` WebAssembly component that the Rust
[`aethel-sdk`](https://crates.io/crates/aethel-sdk) embeds. No cryptography is
implemented in JavaScript: every identity, signing, projection and proof
operation calls the component.

**Development use; AI-reviewed, fuzzed, scanned; not a third-party audit.**

- Component SHA-256: `7be435d9565d4ea1be06246ecf962f63b2aa122aed1a254fe715d2acc30392a4`
  (the file in this repository's `core/`, which the Rust SDK embeds)
- Version 0.1.0 tracks aethel-sdk 0.9.3 (aethel-core revision in `core/pin.toml`).
- Apache-2.0.

## Install

```sh
npm install @0x307/aethel-sdk
```

Node 18 or newer (the test suite runs on Node 22). ESM only, with bundled `.d.ts` types. The package makes no
network requests, has no telemetry and runs no install scripts.

## Quickstart

```js
import { Identity, Purpose, verifyWithPurpose, verifyProjectionProof } from "@0x307/aethel-sdk";

// The secret key is derived and kept inside the component. Only the public key comes out.
const identity = Identity.generate();
console.log(identity.publicKeyMultibase().slice(0, 16) + "...");

// Sign under a registered purpose. The signature will not verify under any other.
const login = Purpose.fromName("AUTH_LOGIN_V1");
const signature = identity.signWithPurpose(login, "sign me in");
console.log(verifyWithPurpose(identity.publicKey(), login, "sign me in", signature)); // true
console.log(verifyWithPurpose(identity.publicKey(), Purpose.fromName("AUTH_ENROL_V1"), "sign me in", signature)); // false

// Project at a context and prove ownership. One call, one randomness value for both.
const proven = identity.projectAndProveAt("login-challenge-7");
const projection = proven.projectionBytes(); // aethel-plp-1 wire bytes
const proof = proven.proofBytes();
console.log(verifyProjectionProof(projection, proof, "login-challenge-7")); // true
console.log(verifyProjectionProof(projection, proof, "login-challenge-8")); // false
```

Messages and contexts are `Uint8Array` or a string (encoded as UTF-8). Keys,
signatures, projections and proofs are `Uint8Array`.

## API

Names mirror the Rust SDK, in camelCase.

| JavaScript | Rust SDK |
| --- | --- |
| `Identity.generate()`, `Identity.fromEntropy(bytes)` | `Identity::generate`, `from_entropy` |
| `identity.publicKey()`, `publicKeyMultibase()` | `public_key`, `public_key_multibase` |
| `identity.sign(msg)`, `signWithPurpose(purpose, msg)` | `sign`, `sign_with_purpose` |
| `identity.projectAt(ctx)`, `projectAtWithRandomness` | `project_at`, `project_at_with_randomness` |
| `identity.projectAndProveAt(ctx)`, `...WithRandomness` | `project_and_prove_at`, `..._with_randomness` |
| `identity.exportSealed(key)`, `Identity.openSealed(sealed, key)` | `export_sealed`, `open_sealed` |
| `verify`, `verifyWithPurpose`, `verifyProjectionProof` | `verify`, `verify_with_purpose`, `verify_projection_proof` |
| `new Verifier()` with the same three verify methods | `Verifier` |
| `Purpose.registered()`, `Purpose.fromName(name)` | `Purpose::registered`, `from_name` |
| `publicKeyFromMultibase(string)` | `public_key_from_multibase` |

Verify functions return `false` for a well-formed signature or proof that does
not verify, and throw `AethelError` (with a `code`) only when the input cannot be
processed, as in Rust. `Identity.dispose()` drops an identity and stops the
component instance that holds its secret. Byte encodings (signatures, the
`aethel-plp-1` projection and proof, the Multikey string, sealed blobs) are
produced by the component or match the Rust SDK exactly; the tests check values
crossing in both directions.

## Integrity check at load

The package carries the expected SHA-256 of the component as a constant. Before
anything is compiled or run, the bundled component file is hashed and compared;
a mismatch throws `IntegrityError` and nothing executes. The core modules that
`jco` derives from the component (these are what actually run) are checked the
same way against hashes recorded when the package was built. The bindings and the
component copy are generated from `core/` by `npm run build`, never by hand.

## Secrets

Key material stays inside the component's `master-identity` resource. The API
never returns or logs a secret key or the master seed, and `Identity` prints as
its public key only. The entropy and projection randomness buffers the SDK
creates are zeroed after use. Be aware of what this cannot do: JavaScript has no
way to wipe the component's own linear memory, so secrets in it are released when
the identity is disposed or garbage collected, not scrubbed. Buffers you pass to
`fromEntropy` or `...WithRandomness` belong to you; wipe them yourself.
`exportSealed` returns an identity encrypted by the component under your key
(32 or more bytes of key material, not a password); it is still sensitive.

## What is left out

- **Recovery shares** (`split_for_recovery`, `recover_from_shares`, the
  `RecoveryShare` types). They carry recovery-sensitive material, so they are not
  exposed here yet.
- **Credentials and presentations** (`Credential`, `verify_presentation`). They
  sit behind the Rust SDK's `experimental-credentials` feature, which is off by
  default and not for production use.
- **Typed `pqc-sig` wrappers** (`sign_typed`, `verify_typed`, `SigPublicKey`,
  `Signature`). They need the Rust-only `pqc-sig` crate; raw bytes and the
  Multikey string cover the same ground.
- **`aethel-keys` persistence.** Use `exportSealed` and `Identity.openSealed`
  with a key from your own keystore.
- **Browsers.** Not a goal for now; the loader reads the bundled files with
  Node's `fs`.

## Build and test

```sh
npm install
npm test               # builds from ../core, then runs node:test
npm run test:interop   # needs cargo; Rust and JS verify each other's values
```

Apache-2.0. See `LICENSE` and `NOTICE`.
