export {
  Identity,
  Projection,
  ProvenProjection,
  MIN_ENTROPY_BYTES,
  MIN_PROJECTION_RANDOMNESS_BYTES,
  MIN_SEAL_KEY_BYTES,
  PROJECTION_COEFFICIENTS,
} from "./identity.js";
export { Purpose } from "./purpose.js";
export { Verifier, verify, verifyWithPurpose, verifyProjectionProof } from "./verifier.js";
export { publicKeyFromMultibase, publicKeyToMultibase, ML_DSA_65_PUBLIC_KEY_BYTES } from "./multibase.js";
export { AethelError, IntegrityError } from "./errors.js";
export { declaredComponentSha256, verifyBundledComponent } from "./component.js";
export type { BytesLike } from "./bytes.js";
