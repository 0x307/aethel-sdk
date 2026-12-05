/** The embedded component's bytes are not the bytes this package declares. */
export class IntegrityError extends Error {
  /** The hash the package declares. */
  readonly declared: string;
  /** The hash the bytes actually have. */
  readonly actual: string;
  /** Which file failed the check. */
  readonly file: string;

  constructor(file: string, declared: string, actual: string) {
    super(
      `aethel-core component hash mismatch in ${file}: declared ${declared}, got ${actual}. ` +
        "The bundled artifact is not the one this package claims to ship, so it was not run.",
    );
    this.name = "IntegrityError";
    this.file = file;
    this.declared = declared;
    this.actual = actual;
  }
}

/**
 * The component refused a call, or the SDK refused input before the call.
 *
 * `code` is the component's `identity-error` case (`invalid-input-length`,
 * `serialization-error`, ...), or one of the SDK's own:
 * `unknown-purpose`, `unexpected-projection-rank`, `invalid-public-key`,
 * `disposed`.
 *
 * A well-formed signature or proof that simply does not verify is NOT an error:
 * the verify functions return `false` for it, as in the Rust SDK.
 */
export class AethelError extends Error {
  readonly code: string;

  constructor(code: string, message?: string) {
    super(message ?? `aethel-core rejected the call: ${code}`);
    this.name = "AethelError";
    this.code = code;
  }
}
