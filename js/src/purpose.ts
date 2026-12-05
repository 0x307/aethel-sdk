// Registered signing purposes. A signature made under a purpose does not verify
// under another, nor under the empty context plain `sign` uses.
//
// The registry lives in aethel-core and is read from the bundled component
// (`registered-purposes`), not copied here. A Purpose cannot be built from
// arbitrary bytes: the only ways to get one are Purpose.registered() and
// Purpose.fromName(). A signing context that is not in the registry is an ad
// hoc context string, which is what the registry exists to prevent.

import { AethelError } from "./errors.js";
import type { RegisteredPurpose } from "./generated/interfaces/aethel-core-identity.js";
import { sharedVerifier } from "./verifier.js";

const CONSTRUCT = Symbol("aethel.purpose.construct");
const members = new WeakSet<Purpose>();
let registry: readonly Purpose[] | undefined;

/** A purpose from aethel-core's registry. */
export class Purpose {
  readonly #name: string;
  readonly #bytes: Uint8Array;

  /** Not constructible by callers. Use `Purpose.registered()` or `Purpose.fromName()`. */
  private constructor(token: symbol, name: string, bytes: Uint8Array) {
    if (token !== CONSTRUCT) {
      throw new TypeError("a Purpose cannot be built from bytes; use Purpose.fromName()");
    }
    this.#name = name;
    this.#bytes = bytes;
    members.add(this);
  }

  /** The registry's name for this purpose, for example `AUTH_LOGIN_V1`. */
  get name(): string {
    return this.#name;
  }

  /** The exact bytes the component signs and verifies under (a copy). */
  bytes(): Uint8Array {
    return this.#bytes.slice();
  }

  /** @internal The purpose bytes, checked to be a registry member. */
  static bytesOf(purpose: Purpose): Uint8Array {
    if (!(purpose instanceof Purpose) || !members.has(purpose)) {
      throw new TypeError("purpose must be a Purpose from the registry");
    }
    return purpose.#bytes;
  }

  /** Every registered purpose, in the registry's declaration order. */
  static registered(): readonly Purpose[] {
    registry ??= sharedVerifier().registeredPurposes();
    return registry;
  }

  /** Look a purpose up by its registry name. Throws `AethelError("unknown-purpose")`. */
  static fromName(name: string): Purpose {
    const found = Purpose.registered().find((p) => p.#name === name);
    if (!found) throw new AethelError("unknown-purpose", `${JSON.stringify(name)} is not a registered purpose`);
    return found;
  }

  toString(): string {
    return `Purpose(${this.#name})`;
  }
}

/** @internal Build the registry from the component's listing. */
export function listRegisteredPurposes(listed: RegisteredPurpose[]): readonly Purpose[] {
  return listed.map(
    (p) =>
      new (Purpose as unknown as new (t: symbol, n: string, b: Uint8Array) => Purpose)(
        CONSTRUCT,
        p.name,
        p.bytes.slice(),
      ),
  );
}
