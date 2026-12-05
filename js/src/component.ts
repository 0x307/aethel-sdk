// Loading the bundled aethel:core component, and the claim the package makes
// about it. Mirrors the Rust SDK's artifact.rs and component.rs.
//
// No cryptography lives here. The SHA-256 below is a digest over the bundled
// files, used to refuse a substituted artifact. Every identity, signing,
// projection and proof operation runs inside the component.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { instantiate, type Root } from "./generated/aethel_core.js";
import {
  COMPONENT_FILE,
  COMPONENT_SHA256,
  CORE_MODULE_SHA256,
} from "./generated/integrity.js";
import { AethelError, IntegrityError } from "./errors.js";

const generatedDir = new URL("./generated/", import.meta.url);

/** SHA-256 of `bytes`, as lowercase hex. */
export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** The SHA-256 this package declares for the bundled aethel:core component. */
export const declaredComponentSha256: string = COMPONENT_SHA256;

function checked(file: string, expected: string): Buffer {
  const bytes = readFileSync(fileURLToPath(new URL(file, generatedDir)));
  const actual = sha256Hex(bytes);
  if (actual !== expected) throw new IntegrityError(file, expected, actual);
  return bytes;
}

let modules: Map<string, WebAssembly.Module> | undefined;

/**
 * Check the bundled files against the declared hashes, then compile.
 *
 * The check runs before the bytes reach the WebAssembly engine: an artifact that
 * fails its own check does not get to compile, let alone run. The component file
 * is checked against the hash from core/component.sha256. The core modules jco
 * derived from it are what actually run, so each is checked against the hash
 * recorded when this package was built.
 *
 * A failure is not cached; the same fault reproduces on the next call.
 */
function loadModules(): Map<string, WebAssembly.Module> {
  if (modules) return modules;
  checked(COMPONENT_FILE, COMPONENT_SHA256);
  const compiled = new Map<string, WebAssembly.Module>();
  for (const [file, expected] of Object.entries(CORE_MODULE_SHA256)) {
    compiled.set(file, new WebAssembly.Module(checked(file, expected) as Uint8Array<ArrayBuffer>));
  }
  modules = compiled;
  return compiled;
}

/** Verify the bundled component without instantiating it. Throws `IntegrityError`. */
export function verifyBundledComponent(): void {
  loadModules();
}

/** A fresh component instance. Instances share compiled code and nothing else. */
export function newInstance(): Root {
  const compiled = loadModules();
  const instance = instantiate(
    (name: string) => {
      const module = compiled.get(name);
      if (!module) throw new IntegrityError(name, "(listed in integrity manifest)", "(not found)");
      return module;
    },
    { "aethel:core/types@0.1.0": {} },
    (module, imports) => new WebAssembly.Instance(module, imports),
  );
  if (instance instanceof Promise) throw new Error("aethel: component instantiated asynchronously");
  return instance;
}

/**
 * Run a component call, mapping the component's declared errors to
 * `AethelError`. Anything else (a trap, a host fault) is rethrown untouched.
 */
export function callComponent<T>(fn: () => T): T {
  try {
    return fn();
  } catch (error) {
    const payload = (error as { payload?: { tag?: unknown } } | null)?.payload;
    if (payload && typeof payload.tag === "string") throw new AethelError(payload.tag);
    throw error;
  }
}

/** Whether a thrown value is a declared component error rather than a trap. */
export function isComponentError(error: unknown): boolean {
  return error instanceof AethelError;
}
