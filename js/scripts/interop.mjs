// Cross-language check, both directions, using cargo.
//
//   1. Rust writes a public key, signatures and a projection proof to
//      interop/fixtures/rust-made.txt (public test values, deterministic).
//      test/interop.test.mjs verifies that file in JS.
//   2. JS makes its own signatures and projection proof (fresh OS randomness)
//      into a temp file, and Rust verifies them.
//
// Uses the shared cargo target dir from wt/.cargo/config.toml when present.
// Run with: npm run test:interop

import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Identity, Purpose } from "../dist/index.js";

const pkg = join(dirname(fileURLToPath(import.meta.url)), "..");
const manifest = join(pkg, "interop", "rust", "Cargo.toml");
const fixture = join(pkg, "interop", "fixtures", "rust-made.txt");
const hex = (bytes) => Buffer.from(bytes).toString("hex");

function cargo(...args) {
  const run = spawnSync("cargo", ["run", "--quiet", "--manifest-path", manifest, "--", ...args], {
    stdio: "inherit",
    cwd: pkg,
  });
  if (run.status !== 0) {
    console.error(`interop: cargo ${args.join(" ")} failed (status ${run.status})`);
    process.exit(1);
  }
}

console.log("== Rust writes, JS verifies ==");
cargo("write", fixture);
const tests = spawnSync(process.execPath, ["--test", join(pkg, "test", "interop.test.mjs")], { stdio: "inherit" });
if (tests.status !== 0) process.exit(1);

console.log("== JS writes, Rust verifies ==");
const identity = Identity.generate();
const purpose = Purpose.fromName("AUTH_LOGIN_V1");
const message = new TextEncoder().encode("a message signed in javascript");
const context = new TextEncoder().encode("js-interop-challenge-9");
const proven = identity.projectAndProveAt(context);
const body = Object.entries({
  public_key: hex(identity.publicKey()),
  multibase: identity.publicKeyMultibase(),
  message: hex(message),
  signature: hex(identity.sign(message)),
  purpose: purpose.name,
  purpose_signature: hex(identity.signWithPurpose(purpose, message)),
  context: hex(context),
  projection: hex(proven.projectionBytes()),
  proof: hex(proven.proofBytes()),
})
  .map(([k, v]) => `${k}=${v}\n`)
  .join("");
const dir = mkdtempSync(join(tmpdir(), "aethel-js-interop-"));
try {
  const file = join(dir, "js-made.txt");
  writeFileSync(file, body);
  cargo("verify", file);

  // Control: the same file with one signature byte flipped must fail in Rust.
  const bad = body.replace(/^signature=(..)/m, (_, b) => "signature=" + (parseInt(b, 16) ^ 1).toString(16).padStart(2, "0"));
  if (bad === body) throw new Error("control file was not altered");
  const badFile = join(dir, "js-made-tampered.txt");
  writeFileSync(badFile, bad);
  const status = spawnSync(
    "cargo",
    ["run", "--quiet", "--manifest-path", manifest, "--", "verify", badFile],
    { stdio: "ignore", cwd: pkg },
  ).status;
  if (status === 0) {
    console.error("interop: Rust accepted a tampered JS signature, the check is not discriminating");
    process.exit(1);
  }
  console.log("control ok: Rust rejects a JS signature with one byte flipped");
} finally {
  rmSync(dir, { recursive: true, force: true });
}
console.log("interop: both directions ok");
