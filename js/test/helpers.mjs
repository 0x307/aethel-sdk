import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const root = fileURLToPath(new URL("../", import.meta.url));
export const enc = (s) => new TextEncoder().encode(s);
export const hex = (bytes) => Buffer.from(bytes).toString("hex");
export const unhex = (text) => new Uint8Array(Buffer.from(text, "hex"));

/** Read a `name=value` fixture file. */
export function readFixture(name) {
  const text = readFileSync(new URL(`../interop/fixtures/${name}`, import.meta.url), "utf8");
  return Object.fromEntries(
    text
      .split("\n")
      .filter((line) => line.includes("="))
      .map((line) => [line.slice(0, line.indexOf("=")), line.slice(line.indexOf("=") + 1)]),
  );
}

// Public test values only.
export const ENTROPY_A = enc("deterministic entropy for tests!");
export const ENTROPY_B = enc("a different identity for tests!!");
