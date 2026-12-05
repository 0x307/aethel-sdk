// The bundled component is hashed before it runs. Each negative case is paired
// with an untouched copy that loads, so a refusal cannot be a broken harness.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";
import { declaredComponentSha256, verifyBundledComponent } from "../dist/index.js";
import { root } from "./helpers.mjs";

const COMPONENT = "aethel_core.component.wasm";

/** Copy dist to a temp folder, optionally flip one byte of a file, and try to use it. */
function tryCopy(tamper) {
  const dir = mkdtempSync(join(tmpdir(), "aethel-js-integrity-"));
  try {
    cpSync(join(root, "dist"), dir, { recursive: true });
    if (tamper) {
      const path = join(dir, "generated", tamper);
      const bytes = readFileSync(path);
      bytes[Math.floor(bytes.length / 2)] ^= 0x01;
      writeFileSync(path, bytes);
    }
    const entry = pathToFileURL(join(dir, "index.js")).href;
    const script = `
      import { Identity, IntegrityError } from ${JSON.stringify(entry)};
      try { Identity.generate(); console.log("LOADED"); }
      catch (e) { console.log(e instanceof IntegrityError ? "REFUSED:" + e.file + ":" + e.declared + ":" + e.actual : "OTHER:" + e); }
    `;
    const run = spawnSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8" });
    return run.stdout.trim();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("the declared hash is the SHA-256 of the bundled component file", () => {
  const bytes = readFileSync(join(root, "dist", "generated", COMPONENT));
  assert.equal(createHash("sha256").update(bytes).digest("hex"), declaredComponentSha256);
  const repoDeclared = readFileSync(join(root, "..", "core", "component.sha256"), "utf8").trim().split(/\s+/)[0];
  assert.equal(declaredComponentSha256, repoDeclared);
  assert.doesNotThrow(() => verifyBundledComponent());
});

test("control: an untouched copy of the package loads", () => {
  assert.equal(tryCopy(null), "LOADED");
});

test("one flipped byte in the bundled component is refused, and nothing runs", () => {
  const out = tryCopy(COMPONENT);
  assert.match(out, /^REFUSED:aethel_core\.component\.wasm:/);
  const [, , declared, actual] = out.split(":");
  assert.equal(declared, declaredComponentSha256);
  assert.notEqual(actual, declared);
});

test("one flipped byte in a core module that actually runs is refused", () => {
  const core = readdirSync(join(root, "dist", "generated")).find((f) => /^aethel_core\.core\d*\.wasm$/.test(f));
  assert.ok(core);
  assert.match(tryCopy(core), /^REFUSED:aethel_core\.core/);
});
