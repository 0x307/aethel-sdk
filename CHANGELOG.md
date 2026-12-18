# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to the breaking-change and deprecation rules in
[`STABILITY.md`](./STABILITY.md) rather than strict SemVer prior to `1.0.0` — see that
document for what counts as breaking inside `0.x`.

## [Unreleased]

## [0.10.1] - 2026-12-18

- Documentation and metadata refresh: README banner and links (0x307.com/crates). No API or code change. The embedded aethel-core component and `core/component.sha256` are unchanged.
- Security: the wasmtime requirement is raised from 48.0.9 to 48.0.12, so no build resolves a version affected by RUSTSEC-2026-0691, -0692 or -0693. Patch-level update, no API change. The SDK runs only its own embedded component, on Cranelift rather than Winch.

## [0.10.0] - 2026-12-11

Moves the embedded component to aethel-core 0.8.0 and the requirement to `pqc-sig` 0.6.

### Changed

- **Breaking:** a context is hashed as a whole. `Projection::tau()` returns that hash, not the
  padded context.
- **Breaking:** projections and proofs are `aethel-plp-2`. `aethel-plp-1` bytes from earlier
  releases are refused.

### Migration

- **`Projection::tau()`:** the method is still `tau() -> &[u8]`, but the slice is now the
  component's 32-byte hash of the whole context, not the padded context bytes from earlier
  releases. Callers that compared `tau()` to a padded context must compare against that hash
  instead.
- **Stored projections and proofs:** recreate any stored `aethel-plp-1` projection or proof
  bytes with this release; the component refuses `aethel-plp-1`.

## [0.9.3] - 2026-12-04

A minor addition on the 0.9 line. Additive only: no existing item changes, and the embedded
component is unchanged (still aethel-core 0.7.6). Upgrade from 0.9.2.

### Added

- **PLP ownership proof.** `Identity::project_and_prove_at(context)` returns a
  `ProvenProjection`: a projection and a zero-knowledge proof of ownership for it, both as
  `aethel-plp-1` wire bytes (`projection_bytes()`, `proof_bytes()`). Both come from one value
  of OS randomness, which is wiped after use, and they are held together because the component
  ties a proof to the projection's salt: it does not verify for another identity's projection
  or for a fresh projection of the same identity. `project_and_prove_at_with_randomness` takes
  caller randomness, under the same rules as `project_at_with_randomness`.
- **`verify_projection_proof(projection, proof, context)`**, and the same method on `Verifier`.
  It passes the bytes to the component's `plp-verify-bytes` and returns its answer: `Ok(true)`,
  `Ok(false)` for a well-formed pair that does not verify or was made for a different context,
  and `Err` only for undecodable bytes. The SDK compares nothing itself.

### Documentation

- The README, the crate docs and `ROADMAP.md` no longer list the PLP proof as unwrapped. They
  say what the proof does and does not establish, and carry the 32-byte context limit
  (aethel-core 0.7.x pads or truncates contexts: hash long ones first). PLP proving has not
  been timing-tested.

### Security

- **The `wasmtime` floor in `Cargo.toml` moves from 48.0.8 to 48.0.9** (the lock file resolves
  48.0.10). 48.0.8 is affected by RUSTSEC-2026-0566 and 0567, which `cargo deny` reports;
  48.0.9 fixes both on the 48 line. `wasmtime` is a normal dependency, so consumers get the new
  floor too.

## [0.9.2] - 2026-11-16

A security patch on the 0.9 line. No public API changes. Upgrade from 0.9.1.

Vendors `aethel-core` 0.7.6 (`2a09d1e`).

### Security

- **The embedded component no longer carries RUSTSEC-2026-0385.** The component in 0.9.1
  was built from aethel-core 0.7.5's `Cargo.lock`, which has `ctutils` 0.4.2: the
  non-constant-time mask generation and `u128` comparisons the advisory describes, reached
  through `ml-dsa`. Because it is compiled into `core/aethel_core.component.wasm`,
  `cargo audit` and `cargo deny` cannot see it from a project that depends on this crate.
  aethel-core 0.7.6 locks `ctutils` 0.4.4, the fixed release, and 0.9.2 embeds a component
  built from it. The SDK's own native dependencies were already on a fixed `ctutils`.
- **The `wasmtime` floor in `Cargo.toml` moves from 48.0.7 to 48.0.8.** `wasmtime` is a normal
  dependency of this crate, so its advisories reach SDK users, and 48.0.7 is affected by
  RUSTSEC-2026-0422, 0423 and 0424. 48.0.8 fixes all three on the 48 line.

### Changed

- **The embedded aethel-core component moves from 0.7.5 to 0.7.6.** Re-vendored with
  `scripts/sync-core.sh` at the v0.7.6 commit and reproduced twice in the canonical container.
  Its SHA-256 equals the `component.sha256` published in the aethel-core 0.7.6 crate,
  `7be435d9565d4ea1be06246ecf962f63b2aa122aed1a254fe715d2acc30392a4`.
- **The aethel-core dev-dependency is `=0.7.6`.**
- **`Cargo.lock` moves `pqc-sig` from 0.5.0 to 0.5.2.**

## [0.9.1] - 2026-10-23

A patch release on the 0.9 line. No public API changes. No version was yanked: 0.9.0 and the
releases before it stay published. The 0.9 line continues. When 0.10.0 ships, 0.9 gets
security fixes for 6 months after that date, under the version policy in
[`STABILITY.md`](./STABILITY.md).

Vendors `aethel-core` 0.7.5 (`6cc324d`).

### Changed

- **The embedded aethel-core component moves from 0.7.4 to 0.7.5.** Re-vendored with
  `scripts/sync-core.sh` at the v0.7.5 commit and reproduced twice in the canonical container.
  Its SHA-256 equals the `component.sha256` published in the aethel-core 0.7.5 crate,
  `0a1c677391c11b6ea097ee4e3eea0b0ba44a6def150adac30aed2bbc90beff0d`.
- **The aethel-core dev-dependency is `=0.7.5`.** aethel-core 0.7.5 moved to `pqc-sig` 0.5,
  so the SDK and the core it embeds are now on one `pqc-sig` line. `pqc-sig` 0.4 is no longer
  in this repository's `Cargo.lock`.
- **The `wasmtime` floor in `Cargo.toml` moves from 48.0.1 to 48.0.7.** `wasmtime` is a normal
  dependency of this crate, so its advisories reach SDK users, and the old floor still allowed
  a vulnerable release. 48.0.7 clears RUSTSEC-2026-0325, 0326, 0327, 0353, 0354, 0355 through
  0359, 0361 through 0364, 0378 and 0379. It declares rust-version 1.95, so this crate's MSRV
  does not move.

### Added

- **`AGENT_RECEIPT_V1`** (`aethel-core/agent-receipt/v1`), aethel-core 0.7.5's purpose for an
  agent's receipt, is in `Purpose::registered()` and `Purpose::from_name`. It comes from the
  component, so no SDK code changed to carry it. A test pins it by name and bytes.
  `docs/AGENT-IDENTITY.md` says how to sign a receipt under it.
- **A version policy** in `STABILITY.md`, replacing the old yank rules: nothing is yanked,
  including for a security bug, which is fixed forward with a RustSec advisory; more than one
  line may be live; a legacy line gets security fixes for 6 months after its successor ships,
  then is marked unsupported and stays downloadable. `RELEASING.md` no longer yanks a release
  whose post-publish smoke fails.

### Fixed

- `Cargo.lock` moves the dev-only `ctutils` from 0.4.2 to 0.4.5, for RUSTSEC-2026-0385.
- `deny.toml` drops the RUSTSEC-2025-0141 (bincode) ignore, which matched nothing.
- A rustdoc link in `disclosure` pointed at `crate::MIN_SEAL_KEY_BYTES`, which is not
  re-exported at the root. It now names `crate::identity::MIN_SEAL_KEY_BYTES`.
- **The aethel-core pin test failed from the published crate.** `cargo package` rewrites
  `aethel-core = "=X.Y.Z"` into a `[...dev-dependencies.aethel-core]` table with a `version`
  key, and `tests/embedded_artifact.rs` read only the one-line form. So
  `the_aethel_core_dev_dependency_is_an_exact_crates_io_pin` passed in this repository and
  failed for anyone running the tests from the `.crate`, 0.9.0's included. It now reads both
  forms, and its controls refuse a range, a git source or a missing version in the table form.
  A new CI job, `tests pass from the published crate`, runs the whole suite from the extracted
  archive (`scripts/validate-package.py --run-tests`).

## [0.8.1] - 2026-09-23

Documentation and metadata only. No change to the API, the wire formats or behaviour.

- The README opens with the crate's tier, MSRV, license and audit status, and ends with the
  0x307 crate family: the six crates with their tiers, the runnable examples in
  [0x307/examples](https://github.com/0x307/examples), and one audit statement shared by all
  of them. The same section is in the crate docs, so it renders on docs.rs.
- `Cargo.toml` sets `documentation` (docs.rs) and `homepage` (0x307.com/crates).
- `STABILITY.md` states when a version is yanked.
- `Cargo.lock` moves from pqc-sig 0.4.0, now yanked, to 0.4.1. This lockfile only governs this
  repository's own builds; a crate that depends on this one resolves pqc-sig itself.

## [0.9.0] - 2026-09-30

### Added

- `docs/AGENT-IDENTITY.md`, a guide to running an agent identity: persistence, publishing the
  key, trusting a signer, and offline receipts. Its Rust blocks are compiled as doctests.
- `examples/trusted_signer.rs` and `examples/offline_receipt.rs`, both run in CI. The second
  signs and verifies in separate processes, and CI flips a byte to show verification fails.

- **Purpose-separated signing (COR-18).** `Identity::sign_with_purpose`,
  `Identity::sign_typed_with_purpose`, `verify_with_purpose` and `verify_typed_with_purpose`,
  taking a `Purpose`. A signature made under one purpose fails under every other purpose and
  under the empty context; a plain `sign` signature fails under every purpose. `Purpose` comes
  from aethel-core's registry, read from the embedded component (`Purpose::registered()`,
  `Purpose::from_name`), and has no constructor from bytes, so an ad hoc context string cannot
  be used. A name that is not registered is `Error::UnknownPurpose`. `sign` and `verify` are
  unchanged and remain the empty context. Tests check every registered purpose against every
  other, in both directions against aethel-core's native implementation, and that the SDK's
  registry is core's.

### Changed

- **The embedded aethel-core component moves from 0.7.0 to 0.7.4.** Re-vendored with
  `scripts/sync-core.sh` at the v0.7.4 commit and reproduced twice in the canonical container;
  the digest equals core's own recorded `COMPONENT_SHA256` (`6781752478a8...`). The SDK does not
  expose the new core functions yet; this only changes what is embedded.
- **The aethel-core dev-dependency is an exact crates.io pin, `=0.7.4`, with no git source.**
  The execution proof compares the component against that release's native API, and
  `tests/core_provenance.rs` asserts by bytes that the linked crate and the vendored component
  are the same build. `tests/embedded_artifact.rs` fails if a git source or a range returns, and
  shows it can fail. `scripts/sync-core.sh` no longer rewrites a revision in `Cargo.toml`; it
  refuses to finish unless the pin is the version it just vendored. The crates.io requirement
  check in CI now understands the exact form and has controls for it.

### Changed (BREAKING)

- **`Error` is now `#[non_exhaustive]`.** Downstream code that exhaustively
  matches `Error` must add a wildcard arm (for example, `_ => { ... }`).
  This breaking change permits future error variants without repeatedly
  breaking downstream exhaustive matches. Existing variants and the
  byte-oriented signing and verification APIs remain available.

- Added transport-safe typed public verification material and signatures:
  `public_key_from_multibase`, `Identity::sign_typed`, and `verify_typed`.
  They use `pqc-sig`'s public `SigPublicKey`, `Signature`, and JSON/base64url
  encodings, while Aethel's embedded core remains the only signing and
  verification implementation.
- `Identity::public_key_multibase()` now delegates to canonical `pqc-sig`
  Multikey encoding. Its ML-DSA-65 output is unchanged; the SDK's duplicate
  varint and Multikey encoder were removed.
- `pqc-sig` 0.5 is now a runtime dependency with default features disabled and
  only `std` enabled. CI checks Cargo's resolved feature/dependency graph and
  proves its checker rejects a crypto implementation feature/dependency.
- Existing byte-oriented `Identity::sign` and `verify` APIs remain supported.
  New integrations should use the typed API and JSON when an algorithm-labelled
  signature must cross a process boundary; base64url encodes signature bytes
  and requires an accompanying algorithm at decode time.
- Added the manually triggered post-publish smoke workflow. Its external
  consumer helper was exercised locally against the already published `0.8.1`
  release; that rehearsal does not verify any future unpublished release.
- Release policy requires every post-publish-smoke-driven yank and its reason
  to be recorded in this changelog before the corrected release is published.

## [0.8.0] - 2026-09-20

Aethel ships identity-only. Credentials are a separate line of work, and they come back on by
default once they are sound.

Vendors `aethel-core` 0.7.0 (`b98fe07`).

### Changed (BREAKING)

- **The credential API is behind a new `experimental-credentials` feature, off by default.**
  `Credential`, `Presentation`, `IssuerPublicParameters`, `verify_presentation`,
  `MAX_ATTRIBUTES`, `MIN_ISSUER_SEED_BYTES`, `Identity::issue_credential`, `Identity::present`
  and `Verifier::verify_presentation` no longer compile without it. Reason: `aethel-core`'s
  `SECURITY.md` records that the credential commitment does not hide what it commits to, so a
  presentation reveals every attribute it carries, disclosed or not. That should not be on in a
  default build. Migration, if you depend on it anyway: enable the feature on the dependency
  (`features = ["experimental-credentials"]`).
- **The README quickstart and `examples/quickstart.rs` are identity-only**: generate, sign,
  verify, Multikey, seal and reopen, project. The quickstart now prints a line when it succeeds,
  instead of exiting silently.

### Changed

- **The embedded component is now `aethel-core` 0.7.0 (`b98fe07`).** The previous release vendored
  0.6.0. This passes through 0.6.1, whose only source change was a doc comment, to 0.7.0, which
  adds two constants and changes neither the WIT world nor the component's behaviour.
  `core/wit/aethel-core.wit` is byte-identical across all three, and the native dev-dependency the
  execution proof compares against moved to the same revision.

  **The component's bytes did change**, to `6f87f48a…`. Nothing in its source moved: the crate
  version feeds rustc's symbol-mangling metadata, so a version bump alone produces a different
  artifact. The dev-dependency's version requirement moved from `"0.6"` to `"0.7"` with it —
  `scripts/sync-core.sh` moves the `rev` but not the requirement, which is what C1-03 covers.
- **The component export check is computed from the WIT instead of a hardcoded list.** CI and
  `scripts/sync-core.sh` now run `check-component-exports.py` from the pinned `aethel-core`
  revision, which derives the expected surface from `core/wit/aethel-core.wit` and compares it
  for set equality, types and signatures included. The list it replaces named seven free
  functions and no resource methods, so a component missing `credential.present` passed it in
  both repos. Adding a function to the WIT and not to the component now fails the job with no
  workflow edit.
- **`scripts/sync-core.sh` rewrites the `aethel-core` dev-dependency's `rev` alongside
  `core/pin.toml`.** It used to move the pin and leave `Cargo.toml` alone, creating on every
  run the drift `the_dev_dependency_matches_the_vendored_revision` exists to catch; that drift
  was then reconciled by hand twice. The script also now recommends `cargo test --all-features`,
  because a default run cannot see the credential surface the export check was rewritten to
  cover.

### Added

- A `compile_fail` doctest that proves `aethel_sdk::Credential` is unreachable without the
  feature, and CI steps that build and test with the feature, so gated code cannot rot unseen.
- **A CI job that resolves the `aethel-core` version requirement against crates.io.**
  `cargo publish` drops the git source and resolves that requirement against the registry, and
  nothing local sees it: the git source satisfies the requirement whatever crates.io holds, so a
  requirement that cannot resolve stays green until publish day. That is how 0.5.2's publish
  failed — the requirement said `"0.3"` while every 0.3.x had been yanked upstream.

  The job distinguishes *no matching release* from *every matching release is yanked*. Publish
  reports the first for the second, and that conflation is what made the 0.5.2 incident hard to
  read. Both outcomes get a negative control that asserts the reason rather than just the
  failure, and both controls use real registry state — every `aethel-core` 0.3.x really is
  yanked — so they cannot drift from what they model.
- **`tests/core_provenance.rs`, which requires the linked `aethel-core` and the vendored component
  to describe one build.** `aethel-core` 0.7.0 exposes `COMPONENT_SHA256`; this crate records the
  same digest in `core/component.sha256`. Nothing compared them, and
  `the_dev_dependency_matches_the_vendored_revision` cannot — it compares two strings in two local
  files, which is a question about labels rather than bytes. The test closes the triangle: the
  linked crate, the local record and the embedded bytes must all agree.

  This is C1-03's AC4 in the form that can hold. Comparing revisions cannot work, because
  `core/pin.toml` names merge commits, which did not exist when the crate recorded its own
  provenance.
- **`tests/build_inputs.rs`, which fails if `build.rs` stops declaring a component input.**
  `build.rs` is the entire fix for the 0.4.0 stale-bindings incident and nothing tested it:
  deleting a `rerun-if-changed` line left every other test in the crate green.
- **A CI step that runs the pinned checker's own test suite before trusting it.** This repo
  consumes the export check rather than defining it, so the checker's ability to fail is part
  of what the pin selects. `aethel-core` pairs the checker with a negative control that strips
  `credential.present` and requires rejection; this step is that control's consumer-side half,
  and catches a future pin to a revision whose checker cannot fail.

## [0.7.1] - 2026-09-14

Documentation only. No code, API or embedded-component change; the component is still
`aethel-core` 0.6.0 (`48daed0`).

### Fixed

- **The README quickstart pinned `aethel-sdk = "0.3"`.** Every release before 0.7.0 is
  yanked, so that line failed to resolve for anyone starting fresh ("0.3.2 is yanked"). It
  now names `"0.7"`, and `tests/readme_pin.rs` fails whenever a README dependency line names
  a minor version other than the crate's own. This release exists so the README on
  crates.io stops showing the broken line.
- **The README described HTSS as "5D Hypercube Threshold Secret Sharing".** What ships is
  Shamir 3-of-5, and the README now says so.

### Changed

- **The quickstart milestone is marked shipped.** It was followed cold on 2026-09-14 by two
  blind testers given only the README, crates.io and docs.rs (automated agents, not people):
  3m33s on a clean Linux container and 3m31s on Windows.

## [0.7.0] - 2026-09-10

Vendors `aethel-core` 0.6.0 (`48daed0`).

### Changed

- **The embedded component is now `aethel-core` 0.6.0.** The WIT world gained three
  functions (`plp-verify-bytes`, `encode-projection`, `encode-proof`); every existing
  function and the `identity-error` variant ordinals are unchanged, so no existing binding
  moved. The component now rejects projection and proof coefficients `>= Q` at the
  boundary with `serialization-error` instead of passing them into arithmetic.
- **The native `aethel-core` dev-dependency the execution proof compares against moved to
  the same revision (0.6.0).**

## [0.6.0] - 2026-09-09

Vendors `aethel-core` 0.5.0, which moves the identity path to lattice module rank 4.

### Changed

- **The embedded component is now `aethel-core` 0.5.0, and the identity path runs at module
  rank 4 rather than rank 1.** A projection's `public_b` carries 1024 coefficients instead of
  256, and a presentation's `z_s` and `z_e` are `MODULE_K` polynomials rather than one. The
  WIT record types are unchanged across the move: `public-b`, `commitment-w` and `response-z`
  were `list<u32>` before and after, and only their lengths differ. Bindings are generated
  from `core/wit` at compile time, and that world is byte-identical between 0.4.0 and 0.5.0,
  so no generated type changed.

  Migration: projections and presentations produced by an earlier release do not correspond to
  ones produced by this release, because they describe a different parameter set. Nothing
  persisted by this crate is affected. A sealed identity written by 0.5.x still opens, still
  signs, and its public key is unchanged; only the projections derived from it move. Any
  `public_b` bytes stored outside this crate need to be re-derived by projecting again.

- **`identity::Error` gained an `UnexpectedProjectionRank(usize)` variant.** The enum is not
  `#[non_exhaustive]`, so an exhaustive `match` on it no longer compiles.

  Migration: add an arm for the new variant, or a `_` arm.

### Added

- **`Projection` now refuses a projection whose coefficient count is not the vendored
  parameter set's**, returning `Error::UnexpectedProjectionRank`. This is the reason the rank
  move needs a guard rather than only a re-vendor: because the WIT types did not change, a
  rank-1 component still satisfies the world these bindings are generated from, and neither
  the type system nor the bindings would notice the substitution. A shorter vector would
  otherwise flow through `Projection::to_bytes` into a well-formed encoding of a weaker
  parameter set. Every projection this crate produces passes through the one constructor that
  performs the check.

- **`identity::PROJECTION_COEFFICIENTS`**, the expected count, so the rank a build is running
  at can be asserted from outside the crate.

## [0.5.2] - 2026-09-07

### Fixed

- **The `aethel-core` dev-dependency was still pinned to the 0.3.2 revision after 0.5.0 vendored
  0.4.0.** `tests/component_execution.rs` says it compares the embedded component against
  "aethel-core's native API at the same pinned revision"; for one release that was not true, and
  it compared a 0.4.0 component against 0.3.2's native API and passed. `scripts/sync-core.sh`
  rewrites `core/pin.toml` and does not touch `Cargo.toml`, and nothing checked that they
  agreed.

  `the_dev_dependency_matches_the_vendored_revision` in `tests/embedded_artifact.rs` now fails
  when they disagree. Verified by pointing the pin at a different revision of the same version,
  which is the drift cargo cannot catch on its own.

- **`cargo publish` failed** because the same dev-dependency asked for `aethel-core = "0.3"`
  while every 0.3.x had been yanked upstream. Publishing drops the git source and resolves the
  version requirement against crates.io, so a requirement that stopped matching the pinned
  revision goes unnoticed locally and only surfaces at publish. Now `"0.4"`, matching what is
  vendored.

## [0.5.1] - 2026-09-07

Documentation, from a second blind test against the published 0.5.0. One reader built against
it cold and reached a working program in 3m46s; a second was asked only what the documentation
led them to *believe*, which found more than the build did.

### Fixed

- **`Presentation`'s docs named `Projection` as having `from_bytes`. It does not.** A reader
  wrote `Projection::from_bytes` on the strength of that sentence, got `E0599`, and could not
  tell from the docs whether they had hit a bug, an unreleased feature, or a doc error. That
  was the one moment in the run they wanted to open the source. Introduced in 0.4.0.
- **`verify_presentation` claimed a public verifying endpoint was possible** while
  `Presentation` said it has no serialised form. Both are true separately and they contradict
  each other: a presentation can only be verified in the process that made it, so the endpoint
  cannot be built yet. The claim now says what the split does buy and what it does not.

### Added

- **A "What `Ok(true)` does and does not mean" section on `verify_presentation` itself.** The
  self-assertion caveat was on the module page and the `IssuerPublicParameters` page, and a
  reader arriving from an IDE lands on the function, where none of it was.
- **The crate root now leads with the two limits** that decide whether this is usable for a
  given purpose, before the feature list. A reader who only skimmed the root came away
  believing this was a working credentials system with one known gap, and revised only on
  reaching a type page. The honesty was there; the ordering buried it.
- **A "what you are responsible for" summary in the crate docs**, and the out-of-scope list,
  rather than only a link to `SECURITY-MODEL.md`. That file is cited as the authority on what
  is claimed and is the one document a docs.rs reader cannot open.
- `MIN_ISSUER_SEED_BYTES`. The issuer seed was the only secret input without a stated length:
  entropy, seal keys and projection randomness all had one. Both blind rounds flagged it, and
  the second said its 32-byte guess came from prior knowledge rather than from us.
- `MAX_ATTRIBUTES` states its value where it is read, and `issue_credential` says attribute
  values are `u64` with no encoding for strings, so caller and verifier must agree a mapping
  out of band.
- A runnable `Verifier` example. The docs recommend `Verifier` for anything on a request path
  while every worked example used the free function they tell you not to use there.

## [0.5.0] - 2026-09-07

Embeds `aethel-core` 0.4.0 (`d01258563c7aaf99226b428793873d968180e99f`), which adds issuer
public parameters. Rebuilt hash `5fee03ee725d32da4949d8d0769dc48fe2f68d5b664b33bdd928a889b7f50dd4`,
matching the one `aethel-core` records for that revision.

### Breaking

- **Verification no longer takes the issuer seed.** `verify_presentation` and
  `Verifier::verify_presentation` take [`IssuerPublicParameters`] instead. Previously every
  party that could verify also held the full authority to issue, so an issuer and a verifier
  could not be separate parties and a verifier could not be a public endpoint. Deriving the
  parameters from a seed is one-way, so a compromised verifier can no longer issue against
  anyone else's identity.

  *Migration:* derive once and hold the result.

  ```rust
  let issuer = IssuerPublicParameters::derive(issuer_seed)?;
  verify_presentation(&issuer, &presentation, context)?;
  ```

  `IssuerPublicParameters::as_bytes` / `from_bytes` round-trip the published form, which is
  what you hand to a verifier. `issue_credential` still takes the seed, as it must.

### Fixed

- **`cargo build` silently kept stale bindings after re-vendoring the component.**
  `src/component.rs` generates its bindings from `core/wit` through a proc macro, and cargo
  does not see a file a macro reads. So after `scripts/sync-core.sh` pulled a reshaped world,
  the build succeeded against the *old* bindings and the tests passed while exercising a world
  the shipped component no longer had. It took `cargo clean -p aethel-sdk` to surface the two
  call sites that no longer typechecked, and `sync-core.sh` ends by telling you to run
  `cargo test`, which would have lied. A `build.rs` now declares `core/` as a build input.
  Verified by editing the WIT and confirming a rebuild is triggered.

### Documentation

- **What a verified presentation actually proves, restated.** The docs said the verifier
  "learns that the credential was issued by the issuer they named." It does not. The relation
  checks that the presentation opens to a short preimage under the issuer's parameters, and it
  does not check that an issuer authorised the attribute values. A holder must hold those
  parameters to present at all, so a holder can construct a credential over their own identity
  with attributes of their choosing and it will verify. Disclosed attributes are self-asserted.
  This was wrong before this release in one way and would have been wrong after it in a subtler
  way, which is the more dangerous kind.
- `SECURITY-MODEL.md` gains "Disclosed attributes are self-asserted" and "Issuer public
  parameters are publishable; the issuer seed is not" under what the caller is responsible for.
  The first is the item most likely to be over-read, because selective disclosure sounds like
  it carries an issuer's word.
- Deployments needing "the issuer said this" rather than "the holder says this and the shape is
  right" are pointed at `docs/ISSUER-AUTHENTICATION.md` in `aethel-core`, which states the gap
  and the construction that closes it.

## [0.4.0] - 2026-09-06

Everything here came out of blind-testing the quickstart: three readers were given only the
published crates.io page, no repository access, and told to build something and report every
point where they had to guess. All three succeeded, in about six minutes each. The list below
is what they hit on the way, and two of them independently found the same three API defects.

### Breaking

- **`Presentation::projection()` returns [`Projection`] instead of the raw component type.**
  It previously returned `&EphemeralProjection`, which comes from `aethel-core` and is a
  dev-dependency here, so no consuming crate could name the type: the accessor was unusable
  from outside this crate, and a reader who tried got a type error naming something they could
  not import. It now returns the same `Projection` that `Identity::project_at` produces, so
  `tau()`, `salt()`, `public_b()` and `to_bytes()` are available.

  *Migration:* field access becomes a method call. `presentation.projection().public_b` becomes
  `presentation.projection().public_b()`, and likewise for `tau` and `salt`.

- **`Credential::attribute_names()` returns only the attributes you issued over.** A credential
  occupies eight slots internally and the unused ones carry placeholder names; those
  placeholders were being returned to callers, so issuing over three attributes gave back
  `["tier", "age", "region", "__unused_3", ...]`. One reader noted they would have rendered the
  placeholders in a UI. `Debug` for `Credential` no longer shows them either.

  *Migration:* if you were filtering out `__unused_` prefixes yourself, stop.

- **A placeholder slot name is no longer disclosable.** `present()` searched all eight slot
  names, so `__unused_1` resolved to a slot and produced a valid disclosure of an attribute
  that was never issued. Name lookup is now restricted to the issued prefix, and an unissued
  name returns `UnknownAttribute` as it always should have.

### Fixed

- Recovery against a wrong `expected_root` reported "shares belong to different recovery sets"
  when the shares were all from one set and the root was the wrong input. It now names both
  possibilities instead of asserting the one that was false.

### Added

- **A runnable example on the crate's front page, and one on `verify`.** Both are doctests, so
  CI runs them. The published API previously had no code example anywhere: readers assembled
  their programs from type signatures alone, and the one worked example the docs pointed at
  (`examples/quickstart.rs`) was not reachable from the rendered documentation.
- `verify`'s documentation now names the `is_ok()` trap directly. `verify(..).is_ok()` is true
  for a signature that did not verify, and one reader identified this as the one place a
  newcomer could ship a program that accepts every signature.
- The crate documentation and README now state the build cost before you pay it: this crate
  embeds a WebAssembly runtime, so it pulls wasmtime and Cranelift, and a cold build takes
  minutes and a gigabyte. All three readers sat through it not knowing whether the build had
  hung. Both also now say the crate is host-only and will not build for `wasm32-unknown-unknown`.
- `MIN_ENTROPY_BYTES`, `MIN_SEAL_KEY_BYTES` and `MIN_PROJECTION_RANDOMNESS_BYTES` state their
  value in prose rather than only in the constant, and `MIN_SEAL_KEY_BYTES` now says that the
  length is enforced while the quality of the bytes is not and cannot be.
- `MIN_SEAL_KEY_BYTES` also says where to get a key. The docs told readers not to use a
  password without naming a way to produce a real key, and one reader had to guess a crate and
  version to make one.
- `recover_from_shares` documents that it takes three shares of the five, where `expected_root`
  comes from, and that a wrong sealing key surfaces as the sealed-blob error rather than a
  distinct variant.
- `README.md` gains the `[dependencies]` line it never had, and the crate documentation links
  `SECURITY-MODEL.md`, which was cited as required reading while being unreachable from any
  published page.
- `documentation` and `homepage` are set in the manifest. Neither was, so nothing pointed a
  reader from crates.io to docs.rs.

### Documentation

- **Verifying a presentation currently requires the issuer's secret seed**, which means any
  party that can verify can also issue. This is now stated in "What is not built anywhere"
  alongside the other gaps. Two readers found it independently and both re-read the pages twice
  assuming they had misunderstood the parameter; neither could tell whether it was intended.
  It is a limitation of the current `aethel-core` world rather than of the construction, and
  fixing it properly means issuer public parameters upstream.
- **`Presentation` has no serialised form**, though it is described as what the holder sends.
  Stated on the type. Together with the issuer-seed limitation, cross-party disclosure is not
  yet deployable, and saying so is better than letting a reader discover it while building.
- The README no longer opens by saying the crate "is planned as" and "is meant to give" before
  listing what runs today. It has run for several releases.
- "Runs today" no longer opens with `LICENSE`, `CI` and the other scaffolding. A reader
  scanning that list wants to know what they can call.

## [0.3.3] - 2026-09-06

The first release whose version does not match the `aethel-core` it embeds. That is deliberate
and is now policy: see [`STABILITY.md`](./STABILITY.md) section 6. The embedded revision is
recorded in `core/pin.toml` and stated in every release entry, which identifies the pair more
precisely than a matching number ever did. This release embeds `aethel-core` 0.3.2,
`a09787d67a120f1d8a81b41755acf1e75c8f3289`, unchanged from 0.3.2.

Four of the five verbs the SDK advertises now work: generate, sign and verify; project;
disclose; and recover. The quickstart and predicate proofs are what remain.

### Added

- `Identity::project_at(context)`, PLP contextual projection. Each call samples fresh secret
  randomness from the OS, so two projections at the same context carry different salts and
  independent context matrices. The master secret stays inside the component.
- `Identity::project_at_with_randomness(context, randomness)`, for the cases that need a
  reproducible projection, such as tests or a protocol flow that must present the same
  projection twice. The randomness must be fresh and secret in ordinary use; reusing it at
  one context reproduces the projection byte-for-byte.
- `Projection`, exposing only public material: the padded context tag, the public salt, the
  public coefficients, and `to_bytes()` over the three of them.
- `MIN_PROJECTION_RANDOMNESS_BYTES`.
- `examples/projection.rs`, the worked example the README points at.
- `Identity::split_for_recovery()` and `Identity::recover_from_shares()`, authenticated 3-of-5
  HTSS recovery, with `RecoveryShare`, `RecoveryShareSet`, and the `InvalidRecoveryMaterial`
  error. What is split is the sealed identity blob rather than the raw signing key: the
  component never returns that, so the sealed representation is the only thing above L1 there
  is to split. Recovery consequently needs the original sealing key as well as a threshold of
  shares, which the README states up front.

  `recover_from_shares` takes the authenticating Merkle root as its own argument. The
  serialized envelope also carries a claimed root for transport, but that copy is treated as
  untrusted: a share set that supplies its own root can authenticate itself, which is what
  `aethel-core`'s `htss-split` documentation means when it says it does not vouch for the root.
  The root must be retained separately and passed in. Substitution, fabricated share content,
  duplicate indices, and oversized share sets are each rejected and each covered by a test.
- `Identity::public_key_multibase()`, the public key as a W3C Multikey: base58btc over the
  registered ML-DSA-65 multicodec code and the key bytes. `public_key()` returns raw bytes
  that name no algorithm; a Multikey names it in-band, so a verifier that has never seen this
  SDK can decode it. Checked in `tests/multikey.rs` against the third-party `multibase` crate
  and against `pqc-sig`, two decoders that share no code with the encoder, plus a negative
  control that a key announcing a different algorithm is refused.
- `ML_DSA_65_MULTICODEC`.

### Changed

- SDK versions no longer track `aethel-core`'s. `0.1.5` said they did; they now version
  independently, because holding them equal means either cutting empty releases here to chase
  a core version or sitting on a shipped feature waiting for one. The pin identifies the pair
  instead: `core/pin.toml` names the revision, `core/component.sha256` names the artifact, both
  ship in the package, and every release entry states the embedded revision. See
  [`STABILITY.md`](./STABILITY.md) section 6.

### Added

- Offline generation is now proven in CI rather than asserted. The `offline generation
  (network-isolated)` job runs the suite inside a network namespace with no interface, and
  `tests/network_isolation_negative_control.rs` opens a real TCP connection that the job
  requires to **fail** there. Without that control, isolation silently ceasing to apply and
  isolation working look identical from a passing suite. Mirrors `aethel-core`'s proof of the
  same property, deliberately: the core proves its generation reaches nothing, and this proves
  the SDK around it did not introduce a fetch.

### Fixed

- The published package now contains `examples/`. The README tells the reader to run
  `cargo run --example projection` and `--example quickstart`, and neither was in the package,
  so that instruction could not be followed from what crates.io served. `scripts/` now also
  carries the comparison check and its allowlist, which `SECURITY-MODEL.md` names as the
  enforcement behind the timing claim: a claim you cannot inspect from the package you
  installed is worth less.

### Security

- `SECURITY-MODEL.md`, the published security model. It states what this crate claims and how
  each claim is checked, what the caller is responsible for (the sealing key as a single point
  of failure, storing the HTSS root apart from the shares, projection randomness, that
  authenticated is not confidential, entropy quality), and what is out of scope (side channels
  above L1, physical attacks, `aethel-runtime`, predicate proofs, and the correctness of
  `aethel-core`'s constructions). It says in its second paragraph that there has been no
  third-party audit, and it records why 0.1.0 and 0.1.5 were yanked.
- The narrow timing claim is now written down and enforced. `aethel-core` compares
  authentication-bearing bytes in constant time in `ct_verify.rs`, and this crate must not
  undo that with a plain `==` on a signature, a proof, or key material. Every comparison that
  decides whether something verifies happens inside the component; the SDK passes the bytes
  across the boundary and returns the answer. `scripts/check-comparisons.sh` runs in CI and
  fails on any equality in `src/` not listed in `scripts/allowed-comparisons.txt` with a
  written reason, so a new one is a decision rather than an unremarked diff. The three listed
  today are a build-metadata key name, the embedded component's published hash, and a public
  attribute name. None of this claims the SDK, the host runtime, or a calling application is
  constant-time end to end, and the README says so.

## [0.3.2] - 2026-09-03

### Security

- **`aethel-sdk` 0.1.0 and 0.1.5 were yanked from crates.io.** Both embedded `aethel-core`
  at `d8b53ef7d80cefb5748ea19e5a73afa2951b0660`, the exact revision an external security
  assessment ran against before its findings were fixed. This release embeds 0.3.2, which
  contains those fixes, and is the first version anyone can newly adopt since the yank.
  Lockfiles that already resolved a yanked version are unaffected and keep building; there
  was simply nothing new to install until this release.

### Changed

- The embedded component moved to `aethel-core` 0.3.2
  (`a09787d67a120f1d8a81b41755acf1e75c8f3289`), via `scripts/sync-core.sh`. The WIT world
  reshaped in four ways relative to the previously-embedded `d8b53ef`, none of which touch
  this crate's public API: `ephemeral-projection` drops `matrix-a` for a per-projection
  `salt` (`A` is now derived from `(tau, salt)` rather than trusted off the wire),
  `htss-reconstruct` takes and checks a Merkle root before interpolating, `identity-error`
  gains `invalid-share-set`, and the free-standing `for_proving` projection helper is gone in
  favor of `project_at_context`. None of the four are reachable through this SDK today — PLP
  contextual projection and HTSS recovery are still unbuilt on the SDK surface (see
  [ROADMAP.md](./ROADMAP.md)) — so there is no migration on this side.

  0.3.2 rather than 0.3.1: `aethel-core`'s own `pqc-sig` dependency was still pinned to a
  version that crates.io had since yanked (CRA-8), which broke this crate's `cargo-deny`
  advisories check and, it turned out, broke a from-scratch `cargo add aethel-core` for
  anyone. Fixed upstream and re-verified before this re-pin.

  | | |
  |---|---|
  | artifact | `core/aethel_core.component.wasm` |
  | SHA-256 | `375bf1f3c546fef84b45757417c39e22729b7df44063e8658bb6d0a973bc5218` |
  | aethel-core revision | `a09787d67a120f1d8a81b41755acf1e75c8f3289` |
  | canonical toolchain | ubuntu-24.04, Rust 1.97.0, wasm-tools 1.258.0 |

- The `aethel-core` dev-dependency moves off the yanked `^0.1` line to `^0.3`.

### Fixed

- `tests/fixtures/sealed-identity.bin` regenerated against the 0.3.2 component; the fixture
  sealed under `d8b53ef` did not open against it.
- CI and `scripts/sync-core.sh` silence three lint categories (`unexpected_cfgs`,
  `dead_code`, `missing_docs`) that surface when building the pinned `aethel-core` revision
  as a component. Confirmed benign for this exact revision rather than assumed: the
  dead-code warnings are the retired standalone SAAP interface, kept in `aethel-core` only so
  two of its own test files can pin its historical defects; the lone `unexpected_cfg` is a
  stale `#[cfg(feature = "wasm")]` left from a removed feature. Tracked for a real fix
  upstream rather than re-verified by hand on every sync — CRA-7.

## [0.1.5] - 2026-08-31

Version numbers track `aethel-core`, so the SDK and the component it embeds are
identifiable as a pair. `0.1.0` was published before this changelog was split into
released sections; everything below is what that release and this one contain together.

### Changed

- The embedded component moved to `aethel-core` 0.1.5
  (`d8b53ef7d80cefb5748ea19e5a73afa2951b0660`), whose world no longer exports the
  superseded `attestation` interface. Nothing in this crate's public API used it, so
  there is no migration on this side: `Identity::issue_credential()`,
  `Identity::present()` and `verify_presentation()` are unchanged and go through
  `saap-verify-presentation`, as they already did.

  | | |
  |---|---|
  | artifact | `core/aethel_core.component.wasm` |
  | SHA-256 | `6a8ab7c07c0a100e2e3d3e0ec3362f0d6d93585be1e923bf8027613c86de0da9` |
  | aethel-core revision | `d8b53ef7d80cefb5748ea19e5a73afa2951b0660` |
  | canonical toolchain | ubuntu-24.04, Rust 1.97.0, wasm-tools 1.258.0 |

### Fixed

- `scripts/sync-core.sh` checked the rebuilt component for `saap-prove` and
  `saap-verify`, which 0.1.5 removed. Re-vendoring onto any newer core would have failed
  on that stale assertion rather than on anything real. It now checks the operations the
  world actually declares.

### Added

- The `aethel:core` WebAssembly component is embedded in the crate, built from a pinned
  `aethel-core` revision. The artifact, the SHA-256 the package declares for it, and the
  revision and toolchain that produced it are checked in together under `core/`.

  | | |
  |---|---|
  | artifact | `core/aethel_core.component.wasm` |
  | SHA-256 | `0437b9aa6dcd338c7ae03d2551c1ad3a43258d65d85b860d4a2d91d0f0a99c7b` |
  | aethel-core revision | `20c02db2da6fa54cc047cca6c3c37bfc1fb5f57e` |
  | canonical toolchain | ubuntu-24.04, Rust 1.97.0, wasm-tools 1.258.0 |

  The hash is platform-specific. See the README for how to rebuild it and compare.
- `scripts/sync-core.sh` re-vendors the WIT world, rebuilds the component, and rewrites the
  declared hash from the pinned revision, in a container pinned to the canonical platform so
  it can be run from any host. This is the documented command for moving to a newer
  `aethel-core`.
- A `component` CI job that rebuilds the artifact from the pinned revision, requires two
  builds to be byte-identical, requires the result to equal the committed artifact and the
  declared hash, and includes a positive control that a modified artifact is detected.
- Tests over the embedded artifact: it is present, it is a component rather than a core
  module, and its hash matches what the package declares. Each is paired with a positive
  control feeding the same machinery an artifact known to be wrong.
- README instructions for rebuilding the component and comparing it yourself, including why
  the hash is platform-specific.
- `aethel_sdk::component::load()`, which checks the declared hash before the bytes reach the
  runtime and instantiates the component through bindings generated from `core/wit/` at
  compile time. Nothing is hand-written against the world.
- An execution proof: the embedded component instantiates, its PLP projection agrees with
  `aethel-core`'s native API coefficient for coefficient, prove and verify round-trip, HTSS
  round-trips and reports `threshold-not-met` below threshold, and typed errors reach the
  caller rather than sentinels. Positive controls cover the integrity gate and the comparison
  itself.
- A `wasm32` CI job, because `wasmtime` is a host runtime scoped away from
  `wasm32-unknown-unknown` and that scoping needs a job rather than a comment.

- `Identity::generate()`, `Identity::from_entropy()`, `Identity::sign()` and `verify()`. The
  signing key is derived inside the component from entropy this crate supplies and never enters
  this process; only the public key crosses back. `Debug` on `Identity` prints a public key
  fingerprint and says where the secret lives.
- A quickstart in the README that generates an identity, signs, and verifies.
- The embedded component moved to `aethel-core` `55ceb20`, which adds the `master-identity`
  resource, `sign` and `verify-signature` to the world. Re-vendored with
  `scripts/sync-core.sh`, which needed no source changes here.
- `scripts/sync-core.sh` now works from Git Bash on Windows. It was passing container-absolute
  paths through MSYS path conversion, so `/out/build.sh` reached Docker as a Windows path and
  the run failed.

- **Selective disclosure.** `Identity::issue_credential()`, `Identity::present()` and
  `verify_presentation()`. Attributes are named end to end; no bitmask appears in the API, and a
  name the credential does not carry is an error rather than a silent no-op.
- **Sealed persistence.** `Identity::export_sealed()` and `Identity::open_sealed()`. The sealing
  input is a key, not a password: it must be high-entropy key material, because the component
  stretches it with SHAKE-256, which is fast by design.
- A cross-platform sealing fixture. `tests/fixtures/sealed-identity.bin` is sealed on Windows
  and opened by CI on Linux, so "written on one platform, loads on another" is tested rather
  than assumed.
- The component moved to `aethel-core` `a9b778c`, which adds the credential resource, sealed
  export and import, and widens attribute encoding to the full `u64` range.

### Changed

- The README no longer says SAAP disclosure does not work, because it does. It now states the
  limitation that remains: predicate proofs over hidden attributes are not implemented, so you
  can disclose a value or hide it, but not prove a statement about a hidden one.

### Security

- `wasmtime` is pinned at 48.0.1. The version originally copied from `aethel-core`, 34.0.2,
  carries 17 open RustSec advisories including sandbox escapes and out-of-bounds writes. That
  is a dev-dependency upstream and a runtime dependency here, so it was upgraded rather than
  inherited. `cargo deny check` passes on advisories, bans, licenses and sources.

### Notes

- Predicate proofs over hidden attributes are deliberately not built. You can disclose an
  attribute's value or hide it; you cannot prove a statement about a hidden one, so "age over
  21 without revealing age" does not work yet. A method name on this crate should not be read
  as evidence that it does.
- No crypto is implemented in this crate and none ever will be. The SHA-256 dependency is an
  integrity check over the embedded bytes, not an operation of the identity protocol.

- Initial scaffolding, no functionality yet. Repo structure, program artifacts (LICENSE,
  NOTICE, SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, STABILITY.md), CI, and a
  placeholder crate that builds and tests cleanly with nothing to test. See
  [ROADMAP.md](./ROADMAP.md) for what's designed but not yet built.
