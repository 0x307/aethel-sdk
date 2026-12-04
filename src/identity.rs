//! Generating an identity, signing with it, and verifying signatures.
//!
//! This is the ergonomic surface, and it is deliberately thin. Every
//! cryptographic operation happens inside the embedded component: this module
//! sources entropy, converts types, and calls across. If you find yourself
//! adding an algorithm here, it belongs in `aethel-core` instead. That is the
//! charter's L1 rule, and it is what makes "one artifact, embedded by every
//! language" true rather than aspirational.
//!
//! # Where the secret lives
//!
//! Nowhere in this crate. [`Identity`] holds a resource handle into the
//! component instance, not key material. The ML-DSA-65 signing key and the PLP
//! master seed are derived inside the component from entropy this crate
//! supplies, and the only key material that ever crosses back is the public key.
//!
//! That is worth stating precisely, because it is stronger than "we are careful
//! not to log the secret": there is no secret in this address space to log. The
//! entropy passed *in* is not the key either, it is stretched and domain
//! separated inside the component, and this crate zeroizes its copy regardless.
//!
//! # One instance per identity
//!
//! Each [`Identity`] owns its own component instance. That costs memory but
//! keeps the model obvious: dropping an identity drops the instance holding its
//! secret, and two identities cannot observe each other.

use pqc_sig::{SigAlgorithm, SigPublicKey, Signature};

use crate::purpose::Purpose;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::component::exports::aethel::core::identity::EphemeralProjection;
use crate::component::{
    self, aethel::core::types::IdentityError, exports::aethel::core::secret_sharing::HtssShare,
    AethelCore, LoadError,
};
use wasmtime::component::ResourceAny;
use wasmtime::Store;

/// Minimum entropy accepted by the component's key derivation: 32 bytes.
///
/// Anything shorter is refused with `IdentityError::InvalidInputLength`.
pub const MIN_ENTROPY_BYTES: usize = 32;
/// Minimum bytes of secret randomness required for one PLP projection: 32.
pub const MIN_PROJECTION_RANDOMNESS_BYTES: usize = 32;

/// Coefficients in a projection's public vector (b_tau): 1024.
///
/// The lattice module rank is part of the artifact's identity, not a tuning
/// knob. aethel-core moved the identity path from rank 1 to rank 4 in 0.5.0,
/// which quadrupled this length while leaving the WIT record types unchanged:
/// `public-b` was `list<u32>` before and after. That is precisely why it is
/// checked here. A rank-1 component still satisfies the world this crate
/// generates bindings from, so nothing in the type system or the bindings
/// would notice the substitution, and a shorter vector would flow through
/// [`Projection::to_bytes`] into a well-formed encoding of a weaker parameter
/// set.
pub const PROJECTION_COEFFICIENTS: usize = 1024;

/// The multicodec code for an ML-DSA-65 public key, registered upstream.
///
/// Retained for source compatibility. New code should use
/// [`SigAlgorithm::multicodec_code`], which is the canonical mapping owned by
/// `pqc-sig`.
pub const ML_DSA_65_MULTICODEC: u32 = 0x1211;

/// A public, context-bound PLP projection.
///
/// A projection contains only its padded context tag, public per-projection
/// salt, and public projection coefficients. The identity's PLP master seed
/// stays inside the component and is not represented here.
///
/// Under aethel-core's stated M-LWE security assumptions, the master secret is
/// not derivable from any number of projections made with fresh, secret
/// randomness. That randomness derives the public salt, which in turn derives
/// this projection's context matrix; fresh salts keep same-context projections
/// from sharing the matrix needed for the historical averaging attack. This is
/// a cryptographic property of aethel-core's construction, not one SDK unit
/// tests can prove.
pub struct Projection {
    inner: EphemeralProjection,
}

impl Projection {
    /// Wrap a projection the component produced, refusing one whose module
    /// rank is not the vendored parameter set's.
    ///
    /// Every projection reaching this crate comes through here, so this is the
    /// one place the rank has to be checked.
    pub(crate) fn from_component(inner: EphemeralProjection) -> Result<Self, Error> {
        if inner.public_b.len() != PROJECTION_COEFFICIENTS {
            return Err(Error::UnexpectedProjectionRank(inner.public_b.len()));
        }
        Ok(Self { inner })
    }

    /// The component's own representation, for passing back across the
    /// boundary. Crate-internal: this type is not nameable by a consumer.
    /// Used by the credential path and by the ownership-proof encoder.
    pub(crate) fn as_component(&self) -> &EphemeralProjection {
        &self.inner
    }

    /// The core's padded 32-byte context tag (τ).
    pub fn tau(&self) -> &[u8] {
        &self.inner.tau
    }

    /// The public 32-byte salt that selects this projection's context matrix.
    pub fn salt(&self) -> &[u8] {
        &self.inner.salt
    }

    /// The public projection coefficients (b_τ).
    pub fn public_b(&self) -> &[u32] {
        &self.inner.public_b
    }

    /// Canonical core projection encoding: padded τ, salt, then `public_b`
    /// coefficients as little-endian `u32`s.
    ///
    /// This encoding intentionally excludes the context matrix: core derives
    /// that matrix from τ and salt during verification.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(64 + self.inner.public_b.len() * 4);
        bytes.extend_from_slice(&self.inner.tau);
        bytes.extend_from_slice(&self.inner.salt);
        for coefficient in &self.inner.public_b {
            bytes.extend_from_slice(&coefficient.to_le_bytes());
        }
        bytes
    }
}

impl core::fmt::Debug for Projection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Projection")
            .field("tau", &self.tau())
            .field("salt", &self.salt())
            .field("public_b_coefficients", &self.public_b().len())
            .finish()
    }
}

/// A projection together with the ownership proof made for it.
///
/// Returned by [`Identity::project_and_prove_at`]. The two are produced in one
/// call from one value of projection randomness, and this type is the only way
/// to hold the pair: its fields are private, there is no constructor, and the
/// proof bytes are reachable only alongside the projection bytes they were made
/// for. That is deliberate. A proof is computed against the projection's context
/// matrix `A`, which is derived from the context and a per-projection salt, so a
/// proof made for one projection does not verify against another, even another
/// of the same identity at the same context. Keeping the pair in one value means
/// a caller cannot pick up the wrong proof by accident.
///
/// # What a verifying proof means
///
/// It is the component's answer to "does this proof verify against this
/// projection, and was the projection made for this context". A `true` says the
/// prover knew the PLP secret behind the projection's public vector. It does not
/// say who the prover is, it does not bind the projection to an ML-DSA public
/// key, and it does not say the identity is trusted or authorised for anything:
/// that is the application's decision. It carries no freshness either. A proof
/// is a value that can be replayed, so a verifier that needs "now" should put a
/// fresh challenge into the context it demands.
///
/// # Contexts
///
/// aethel-core 0.7.x pads or truncates a context to 32 bytes (the K6 limitation
/// in aethel-core's `SECURITY.md`). Two contexts that agree in their first 32
/// bytes are therefore the same context to the component, and a proof made for
/// one verifies for the other. Hash a long context to 32 bytes before passing
/// it, on both sides.
///
/// ```
/// use aethel_sdk::{verify_projection_proof, Identity};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut identity = Identity::generate()?;
/// let proven = identity.project_and_prove_at(b"login-challenge-7")?;
///
/// // Send these two byte strings; the verifier needs nothing else but the
/// // context it expects.
/// let (projection, proof) = (proven.projection_bytes(), proven.proof_bytes());
/// assert!(verify_projection_proof(projection, proof, b"login-challenge-7")?);
/// assert!(!verify_projection_proof(projection, proof, b"login-challenge-8")?);
/// # Ok(())
/// # }
/// ```
pub struct ProvenProjection {
    projection: Projection,
    projection_bytes: Vec<u8>,
    proof_bytes: Vec<u8>,
}

impl ProvenProjection {
    /// The typed projection, for its public accessors.
    pub fn projection(&self) -> &Projection {
        &self.projection
    }

    /// The projection as `aethel-plp-1` wire bytes, encoded by the component.
    ///
    /// This is the form [`verify_projection_proof`] takes. It is not the same
    /// layout as [`Projection::to_bytes`].
    pub fn projection_bytes(&self) -> &[u8] {
        &self.projection_bytes
    }

    /// The ownership proof as `aethel-plp-1` wire bytes, encoded by the
    /// component. Valid only for [`ProvenProjection::projection_bytes`] from
    /// this same value.
    pub fn proof_bytes(&self) -> &[u8] {
        &self.proof_bytes
    }
}

impl core::fmt::Debug for ProvenProjection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProvenProjection")
            .field("projection", &self.projection)
            .field("proof_bytes", &self.proof_bytes.len())
            .finish()
    }
}

/// Anything that can go wrong generating or using an identity.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The embedded component could not be loaded. Includes the integrity
    /// failure case, where the artifact is not the one the package declares.
    Load(LoadError),
    /// The component rejected the call, with its declared reason.
    Component(IdentityError),
    /// A call into the component trapped or otherwise failed at the host
    /// boundary. Distinct from `Component`, which is the operation answering.
    Host(wasmtime::Error),
    /// The operating system would not supply entropy.
    Entropy(getrandom::Error),
    /// A disclosure named an attribute the credential does not carry.
    ///
    /// An error rather than a silent no-op: disclosing nothing when the caller
    /// asked to disclose something produces a perfectly valid proof of the
    /// wrong statement.
    UnknownAttribute(String),
    /// More attributes than a credential has slots for.
    TooManyAttributes(usize),
    /// Recovery material was not a complete, well-formed transport encoding.
    ///
    /// This does not reveal which sensitive share bytes were malformed.
    InvalidRecoveryMaterial(&'static str),
    /// The component returned a projection of the wrong module rank.
    ///
    /// Carries the coefficient count that was returned; the expected count is
    /// [`PROJECTION_COEFFICIENTS`]. This means the loaded component is not the
    /// parameter set this crate vendors, so the projection is refused rather
    /// than encoded.
    UnexpectedProjectionRank(usize),
    /// A pqc-sig transport encoding was malformed.
    PqcSig(pqc_sig::SigError),
    /// Typed public verification material was not ML-DSA-65 or had the wrong
    /// raw public-key length.
    InvalidTypedPublicKey(&'static str),
    /// Typed signature material was not ML-DSA-65 or had the wrong length.
    InvalidTypedSignature(&'static str),
    /// A purpose name that is not in aethel-core's registry.
    UnknownPurpose(String),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Load(e) => write!(f, "{e}"),
            Error::Component(e) => write!(f, "aethel-core rejected the call: {e:?}"),
            Error::Host(e) => write!(f, "the call into the component failed: {e}"),
            Error::Entropy(e) => write!(f, "could not source entropy: {e}"),
            Error::UnknownAttribute(name) => write!(
                f,
                "this credential has no attribute named {name:?}, so it cannot be disclosed"
            ),
            Error::TooManyAttributes(n) => write!(
                f,
                "a credential carries at most 8 attributes, {n} were supplied"
            ),
            Error::InvalidRecoveryMaterial(reason) => {
                write!(f, "invalid recovery material: {reason}")
            }
            Error::UnexpectedProjectionRank(n) => write!(
                f,
                "the component returned a projection with {n} coefficients, expected {PROJECTION_COEFFICIENTS}: this is not the parameter set this crate vendors"
            ),
            Error::PqcSig(e) => write!(f, "invalid pqc-sig encoding: {e}"),
            Error::InvalidTypedPublicKey(reason) => {
                write!(f, "invalid ML-DSA-65 public key: {reason}")
            }
            Error::InvalidTypedSignature(reason) => {
                write!(f, "invalid ML-DSA-65 signature: {reason}")
            }
            Error::UnknownPurpose(name) => write!(f, "{name:?} is not a registered purpose"),
        }
    }
}

impl std::error::Error for Error {}

impl From<LoadError> for Error {
    fn from(e: LoadError) -> Self {
        Error::Load(e)
    }
}

impl From<IdentityError> for Error {
    fn from(e: IdentityError) -> Self {
        Error::Component(e)
    }
}

impl From<wasmtime::Error> for Error {
    fn from(e: wasmtime::Error) -> Self {
        Error::Host(e)
    }
}

impl From<pqc_sig::SigError> for Error {
    fn from(e: pqc_sig::SigError) -> Self {
        Error::PqcSig(e)
    }
}

fn validate_ml_dsa_65_public_key(public_key: &SigPublicKey) -> Result<(), Error> {
    if public_key.algorithm != SigAlgorithm::MlDsa65 {
        return Err(Error::InvalidTypedPublicKey("algorithm must be ML-DSA-65"));
    }
    if public_key.as_bytes().len() != SigAlgorithm::MlDsa65.public_key_size() {
        return Err(Error::InvalidTypedPublicKey("wrong public-key length"));
    }
    Ok(())
}

fn validate_ml_dsa_65_signature(signature: &Signature) -> Result<(), Error> {
    if signature.algorithm != SigAlgorithm::MlDsa65 {
        return Err(Error::InvalidTypedSignature("algorithm must be ML-DSA-65"));
    }
    if signature.as_bytes().len() != SigAlgorithm::MlDsa65.signature_size() {
        return Err(Error::InvalidTypedSignature("wrong signature length"));
    }
    Ok(())
}

/// A post-quantum identity.
///
/// Created by [`Identity::generate`]. The secret key material lives inside the
/// component instance this owns, never in this struct.
pub struct Identity {
    // pub(crate) so the disclosure module can drive the same component instance.
    // A credential handle is only meaningful inside the instance that issued it,
    // so there is one owner of the store and everything else borrows it.
    pub(crate) store: Store<()>,
    pub(crate) bindings: AethelCore,
    pub(crate) handle: ResourceAny,
    public_key: Vec<u8>,
}

const HTSS_TOTAL_SHARES: usize = 5;

/// One authenticated HTSS recovery share.
///
/// The legacy transport encoding carries a claimed 32-byte Merkle root so a
/// share can be transported independently. That root is untrusted metadata:
/// [`Identity::recover_from_shares`] authenticates shares only against its
/// separate `expected_root` argument. This remains recovery-sensitive material;
/// transport encryption and access control are still required.
pub struct RecoveryShare {
    index: u8,
    value: Vec<u8>,
    path: Vec<u8>,
    merkle_root: [u8; 32],
}

impl RecoveryShare {
    /// Encode this share and its claimed Merkle root for transport or storage.
    ///
    /// The bytes contain recovery-sensitive material. They are portable, not
    /// safe to publish.
    pub fn to_bytes(&self) -> Vec<u8> {
        RecoveryShareSet {
            shares: vec![self.clone()],
            merkle_root: self.merkle_root,
        }
        .to_bytes()
    }

    /// Decode one share previously produced by [`RecoveryShare::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut set = RecoveryShareSet::from_bytes(bytes)?;
        if set.shares.len() != 1 {
            return Err(Error::InvalidRecoveryMaterial(
                "a single-share encoding must contain exactly one share",
            ));
        }
        Ok(set.shares.remove(0))
    }
}

impl Clone for RecoveryShare {
    fn clone(&self) -> Self {
        Self {
            index: self.index,
            value: self.value.clone(),
            path: self.path.clone(),
            merkle_root: self.merkle_root,
        }
    }
}

impl core::fmt::Debug for RecoveryShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecoveryShare")
            .field("index", &self.index)
            .field("value", &"<redacted>")
            .field("path", &"<redacted>")
            .field("merkle_root", &"<redacted>")
            .finish()
    }
}

/// A 3-of-5 HTSS recovery set for an identity.
///
/// The legacy encoding keeps shares and their Merkle root together for
/// compatibility. Its root is informational and untrusted at recovery time:
/// retain [`Self::merkle_root`] separately in trusted storage before accepting
/// serialized shares. A store that can replace both can substitute an entire
/// recovery set.
pub struct RecoveryShareSet {
    shares: Vec<RecoveryShare>,
    merkle_root: [u8; 32],
}

impl RecoveryShareSet {
    /// The five authenticated shares. Distribute each share separately.
    pub fn shares(&self) -> &[RecoveryShare] {
        &self.shares
    }

    /// The 32-byte Merkle root emitted by the component for this share set.
    ///
    /// Save this separately in a trusted location. A root decoded from recovery
    /// material is an untrusted claim, not a recovery authority.
    pub fn merkle_root(&self) -> &[u8; 32] {
        &self.merkle_root
    }

    /// Encode all shares and a claimed Merkle root in the legacy versioned
    /// binary format suitable for transport or storage.
    ///
    /// These bytes are recovery-sensitive material and must be protected like
    /// the identity itself. Transport-safe does not mean safe to publish.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            4 + 1
                + 1
                + 32
                + self
                    .shares
                    .iter()
                    .map(|share| 1 + 4 + share.value.len() + 4 + share.path.len())
                    .sum::<usize>(),
        );
        bytes.extend_from_slice(b"ATHR");
        bytes.push(1);
        bytes.push(self.shares.len() as u8);
        bytes.extend_from_slice(&self.merkle_root);
        for share in &self.shares {
            bytes.push(share.index);
            write_recovery_bytes(&mut bytes, &share.value);
            write_recovery_bytes(&mut bytes, &share.path);
        }
        bytes
    }

    /// Decode recovery material produced by [`RecoveryShareSet::to_bytes`].
    ///
    /// The decoded root is an untrusted claim. Supply a separately retained
    /// trusted root to [`Identity::recover_from_shares`] for authentication.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        const HEADER_BYTES: usize = 4 + 1 + 1 + 32;
        if bytes.len() < HEADER_BYTES || &bytes[..4] != b"ATHR" || bytes[4] != 1 {
            return Err(Error::InvalidRecoveryMaterial("unknown encoding"));
        }
        let count = bytes[5] as usize;
        if count == 0 || count > 5 {
            return Err(Error::InvalidRecoveryMaterial("invalid share count"));
        }
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&bytes[6..HEADER_BYTES]);
        let mut offset = HEADER_BYTES;
        let mut shares = Vec::with_capacity(count);
        for _ in 0..count {
            let index = *bytes
                .get(offset)
                .ok_or(Error::InvalidRecoveryMaterial("truncated share index"))?;
            offset += 1;
            let value = read_recovery_bytes(bytes, &mut offset)?;
            let path = read_recovery_bytes(bytes, &mut offset)?;
            shares.push(RecoveryShare {
                index,
                value,
                path,
                merkle_root,
            });
        }
        if offset != bytes.len() {
            return Err(Error::InvalidRecoveryMaterial("trailing bytes"));
        }
        Ok(Self {
            shares,
            merkle_root,
        })
    }
}

impl core::fmt::Debug for RecoveryShareSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecoveryShareSet")
            .field("share_count", &self.shares.len())
            .field("shares", &"<redacted>")
            .field("merkle_root", &"<redacted>")
            .finish()
    }
}

fn write_recovery_bytes(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_le_bytes());
    output.extend_from_slice(value);
}

fn read_recovery_bytes(input: &[u8], offset: &mut usize) -> Result<Vec<u8>, Error> {
    let length_bytes = input
        .get(*offset..*offset + 4)
        .ok_or(Error::InvalidRecoveryMaterial("truncated length"))?;
    let length = u32::from_le_bytes(
        length_bytes
            .try_into()
            .map_err(|_| Error::InvalidRecoveryMaterial("invalid length"))?,
    ) as usize;
    *offset += 4;
    let end = offset
        .checked_add(length)
        .ok_or(Error::InvalidRecoveryMaterial("invalid share length"))?;
    let value = input
        .get(*offset..end)
        .ok_or(Error::InvalidRecoveryMaterial("truncated share data"))?
        .to_vec();
    *offset = end;
    Ok(value)
}

/// Prints the public key fingerprint and nothing else.
///
/// There is no secret in this struct to redact, but formatting it should still
/// be explicit about that rather than deriving `Debug` and letting a future
/// field decide the question by accident.
impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let fingerprint: String = self
            .public_key
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect();
        f.debug_struct("Identity")
            .field("public_key", &format_args!("{fingerprint}..."))
            .field(
                "secret",
                &format_args!("<held in the component, never here>"),
            )
            .finish()
    }
}

impl Identity {
    /// Generate a new identity, sourcing entropy from the operating system.
    ///
    /// The entropy is passed to the component, which derives the signing key and
    /// the PLP master seed from it. Reading the OS CSPRNG is not a cryptographic
    /// operation this crate implements, and it has to happen here: the component
    /// has no WASI and therefore no ambient randomness of its own.
    pub fn generate() -> Result<Self, Error> {
        let mut entropy = [0u8; MIN_ENTROPY_BYTES];
        getrandom::getrandom(&mut entropy).map_err(Error::Entropy)?;
        let identity = Self::from_entropy(&entropy);
        // The component has already stretched this into key material. Wipe our
        // copy either way: it is the input that determines the identity.
        entropy.zeroize();
        identity
    }

    /// Generate an identity from caller-supplied entropy.
    ///
    /// Deterministic: the same entropy always produces the same identity. That
    /// makes tests reproducible, and it makes this the wrong function to reach
    /// for in production unless you are certain about where the bytes came from.
    /// Requires at least [`MIN_ENTROPY_BYTES`].
    pub fn from_entropy(entropy: &[u8]) -> Result<Self, Error> {
        let (mut store, bindings) = component::load()?;

        let handle = bindings
            .aethel_core_identity()
            .master_identity()
            .call_generate(&mut store, entropy)??;

        let public_key = bindings
            .aethel_core_identity()
            .master_identity()
            .call_public_key(&mut store, handle)?;

        Ok(Self {
            store,
            bindings,
            handle,
            public_key,
        })
    }

    /// The ML-DSA-65 public key. Safe to publish.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The public key as a [W3C Multikey][mk]: base58btc, `z`-prefixed, over
    /// the multicodec code for ML-DSA-65 followed by the key bytes.
    ///
    /// This is the interoperable form. `public_key()` returns raw bytes, which
    /// say nothing about which algorithm produced them; a Multikey names the
    /// algorithm in-band, so a verifier that has never seen this SDK can decode
    /// it and know what it is holding.
    ///
    /// The code is `0x1211`, which is registered upstream in the
    /// [multicodec table][mc] for ML-DSA-65, so nothing here is private-use.
    ///
    /// [mk]: https://www.w3.org/TR/controller-document/#multikey
    /// [mc]: https://github.com/multiformats/multicodec
    pub fn public_key_multibase(&self) -> String {
        SigPublicKey::new(SigAlgorithm::MlDsa65, self.public_key.clone())
            .to_multibase()
            .expect("ML-DSA-65 has a canonical Multikey encoding")
    }

    /// Sign a message.
    ///
    /// Deterministic, per FIPS 204: signing the same message twice produces the
    /// same signature.
    pub fn sign(&mut self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let signature = self
            .bindings
            .aethel_core_identity()
            .master_identity()
            .call_sign(&mut self.store, self.handle, message)??;
        Ok(signature)
    }

    /// Sign a message and return an algorithm-labelled signature suitable for
    /// transport via [`Signature::to_json`].
    ///
    /// The actual signing remains inside the embedded aethel-core component.
    /// Use [`verify_typed`] at the receiving end; the existing [`Self::sign`]
    /// byte-oriented API remains available for compatibility.
    pub fn sign_typed(&mut self, message: &[u8]) -> Result<Signature, Error> {
        let signature = Signature::new(SigAlgorithm::MlDsa65, self.sign(message)?);
        validate_ml_dsa_65_signature(&signature)?;
        Ok(signature)
    }

    /// Sign a message under a registered purpose.
    ///
    /// The signature is bound to `purpose`: it fails verification under any
    /// other purpose and under the empty context, which is what [`Self::sign`]
    /// uses. Use one purpose per kind of statement and never sign under a purpose
    /// other than the one the caller asked for.
    pub fn sign_with_purpose(
        &mut self,
        purpose: &Purpose,
        message: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let signature = self
            .bindings
            .aethel_core_identity()
            .master_identity()
            .call_sign_with_purpose(&mut self.store, self.handle, purpose.as_bytes(), message)??;
        Ok(signature)
    }

    /// [`Self::sign_with_purpose`], returned as an algorithm-labelled
    /// [`Signature`]. Verify it with [`verify_typed_with_purpose`].
    pub fn sign_typed_with_purpose(
        &mut self,
        purpose: &Purpose,
        message: &[u8],
    ) -> Result<Signature, Error> {
        let signature = Signature::new(
            SigAlgorithm::MlDsa65,
            self.sign_with_purpose(purpose, message)?,
        );
        validate_ml_dsa_65_signature(&signature)?;
        Ok(signature)
    }

    /// Split this identity's canonical sealed representation into authenticated
    /// 3-of-5 recovery shares.
    ///
    /// The current embedded aethel-core HTSS policy is fixed at 3-of-5. The
    /// raw signing key and PLP master seed never leave the component; instead,
    /// HTSS protects the sealed identity blob that [`Identity::open_sealed`]
    /// canonically imports. `sealing_key` must meet the same requirements as
    /// [`Identity::export_sealed`], and is required again during recovery.
    pub fn split_for_recovery(&mut self, sealing_key: &[u8]) -> Result<RecoveryShareSet, Error> {
        let mut sealed = self.export_sealed(sealing_key)?;
        let split = {
            let sharing = self.bindings.aethel_core_secret_sharing();
            sharing.call_htss_split(&mut self.store, &sealed)?
        };
        sealed.zeroize();
        let (shares, merkle_root) = split?;
        let merkle_root: [u8; 32] = merkle_root
            .try_into()
            .map_err(|_| Error::InvalidRecoveryMaterial("component returned non-32-byte root"))?;
        let shares = shares
            .into_iter()
            .map(|share| RecoveryShare {
                index: share.index,
                value: share.value,
                path: share.path,
                merkle_root,
            })
            .collect();
        Ok(RecoveryShareSet {
            shares,
            merkle_root,
        })
    }

    /// Recover an identity from any three valid shares of one recovery set.
    ///
    /// Pass **three** shares, any three of the five, in any order. Passing more
    /// than the scheme issues is refused; passing fewer than the threshold is
    /// refused by the component as `ThresholdNotMet`.
    ///
    /// `expected_root` comes from [`RecoveryShareSet::merkle_root`] at split
    /// time, and has to be kept somewhere the holder of the shares does not
    /// control. That is the whole point of it: see the type's documentation.
    ///
    /// A wrong `sealing_key` surfaces as the component's sealed-blob error
    /// rather than a distinct "wrong key" variant, because [`Identity::open_sealed`]
    /// makes its failure modes deliberately indistinguishable. That error does
    /// not mean the shares were bad.
    ///
    /// `expected_root` is trusted authentication metadata retained separately
    /// from the untrusted shares, such as in a keychain or an authenticated
    /// recovery record. It must not be sourced from the share bundle supplied
    /// to this method. The component verifies every inclusion path against it
    /// before reconstructing the sealed identity blob, which is then restored
    /// through the canonical [`Identity::open_sealed`] path.
    pub fn recover_from_shares(
        shares: &[RecoveryShare],
        expected_root: &[u8; 32],
        sealing_key: &[u8],
    ) -> Result<Self, Error> {
        if shares.is_empty() {
            return Err(Error::InvalidRecoveryMaterial("no shares supplied"));
        }
        if shares.len() > HTSS_TOTAL_SHARES {
            return Err(Error::Component(IdentityError::InvalidShareSet));
        }
        if shares
            .iter()
            .any(|share| !bool::from(share.merkle_root.ct_eq(expected_root)))
        {
            return Err(Error::InvalidRecoveryMaterial(
                "a share does not authenticate against the supplied root: either the root is                  not the one for this share set, or the shares are from more than one set",
            ));
        }
        let component_shares: Vec<HtssShare> = shares
            .iter()
            .map(|share| HtssShare {
                index: share.index,
                value: share.value.clone(),
                path: share.path.clone(),
            })
            .collect();
        let (mut store, bindings) = component::load()?;
        let mut sealed = bindings
            .aethel_core_secret_sharing()
            .call_htss_reconstruct(&mut store, &component_shares, expected_root)??;
        let identity = Self::open_sealed(&sealed, sealing_key);
        sealed.zeroize();
        identity
    }

    /// Project this identity into `context` with fresh OS-supplied randomness.
    ///
    /// This is the preferred API. Each call samples new secret randomness, so
    /// even two projections at the same context have different salts and
    /// independent context matrices. No master secret leaves the component.
    pub fn project_at(&mut self, context: &[u8]) -> Result<Projection, Error> {
        let mut randomness = [0u8; MIN_PROJECTION_RANDOMNESS_BYTES];
        getrandom::getrandom(&mut randomness).map_err(Error::Entropy)?;
        let projection = self.project_at_with_randomness(context, &randomness);
        randomness.zeroize();
        projection
    }

    /// Project this identity into `context` using caller-provided randomness.
    ///
    /// `randomness` must contain at least
    /// [`MIN_PROJECTION_RANDOMNESS_BYTES`] bytes. In normal use it must be
    /// freshly sampled secret entropy for every projection; derive it
    /// neither from the context nor from identity data. Core derives both the
    /// public salt and the projection error from it.
    ///
    /// Reusing the same randomness at the same context reproduces the same
    /// projection byte-for-byte. That reuse creates no new independent sample,
    /// but using fresh randomness through [`Identity::project_at`] is the safe
    /// default and prevents the shared-matrix averaging attack this construction
    /// is designed to avoid.
    ///
    /// Under aethel-core's stated M-LWE security assumptions, fresh, secret
    /// randomness makes the master secret non-derivable from any number of
    /// projections. The salt it derives gives each projection its own context
    /// matrix, including at a repeated context, so the historical averaging
    /// attack has no shared matrix to use. This is a property of the underlying
    /// cryptographic construction, not a claim SDK unit tests can establish.
    pub fn project_at_with_randomness(
        &mut self,
        context: &[u8],
        randomness: &[u8],
    ) -> Result<Projection, Error> {
        let projection = self
            .bindings
            .aethel_core_identity()
            .master_identity()
            .call_project_at_context(&mut self.store, self.handle, context, randomness)??;
        Projection::from_component(projection)
    }

    /// Project this identity into `context` and prove ownership of that
    /// projection, with fresh OS-supplied randomness.
    ///
    /// One randomness value is drawn, used for both the projection and the
    /// proof, and wiped. The component requires them to be the same value: the
    /// proof is computed against the projection's matrix, which the salt
    /// derived from that randomness selects. Returning both from one call is
    /// what keeps them paired. See [`ProvenProjection`] for what the proof does
    /// and does not establish, and for the 32-byte context limit.
    ///
    /// The identity's secret stays inside the component; only the projection and
    /// the proof come out.
    pub fn project_and_prove_at(&mut self, context: &[u8]) -> Result<ProvenProjection, Error> {
        let mut randomness = [0u8; MIN_PROJECTION_RANDOMNESS_BYTES];
        getrandom::getrandom(&mut randomness).map_err(Error::Entropy)?;
        let proven = self.project_and_prove_at_with_randomness(context, &randomness);
        randomness.zeroize();
        proven
    }

    /// [`Identity::project_and_prove_at`] with caller-provided randomness.
    ///
    /// The same rules as [`Identity::project_at_with_randomness`] apply: at
    /// least [`MIN_PROJECTION_RANDOMNESS_BYTES`] bytes of fresh, secret entropy
    /// per projection, never derived from the context. Reusing randomness at one
    /// context reproduces the same projection and reinstates the shared matrix
    /// the salt exists to prevent. Prefer the method that samples it for you.
    pub fn project_and_prove_at_with_randomness(
        &mut self,
        context: &[u8],
        randomness: &[u8],
    ) -> Result<ProvenProjection, Error> {
        let identity = self.bindings.aethel_core_identity();
        let resource = identity.master_identity();
        let projection = resource.call_project_at_context(
            &mut self.store,
            self.handle,
            context,
            randomness,
        )??;
        let projection = Projection::from_component(projection)?;
        let proof = resource.call_prove(&mut self.store, self.handle, context, randomness)??;
        let projection_bytes =
            identity.call_encode_projection(&mut self.store, projection.as_component())?;
        let proof_bytes = identity.call_encode_proof(&mut self.store, &proof)?;
        Ok(ProvenProjection {
            projection,
            projection_bytes,
            proof_bytes,
        })
    }
}

/// Minimum sealing key length: 32 bytes. See [`Identity::export_sealed`].
///
/// This crate deliberately offers no helper to generate one. A sealing key
/// usually needs to outlive the process and be retrievable later, so where it
/// comes from and where it is stored is an application decision, not something
/// a library should quietly make. To generate one directly, use the `getrandom`
/// crate (already in this crate's dependency tree) or `rand`; to derive one from
/// a password, run Argon2id or scrypt first and pass the output here.
///
/// This length is enforced; the *quality* of the bytes is not, and cannot be.
/// A 32-byte password-derived string satisfies this constant and still produces
/// a blob that falls to a wordlist. See [`Identity::export_sealed`] for how to
/// obtain a key that does not.
pub const MIN_SEAL_KEY_BYTES: usize = 32;

impl Identity {
    /// Seal this identity so it can be stored and loaded again.
    ///
    /// # This takes a key, not a password
    ///
    /// `key` must be at least [`MIN_SEAL_KEY_BYTES`] of **high-entropy** key
    /// material: a key from an OS keychain, an HSM, or a random value you store.
    /// The component stretches it with SHAKE-256, which is fast by design.
    ///
    /// **Do not pass a human-chosen password.** A password needs a deliberately
    /// slow, memory-hard KDF (Argon2id or scrypt) to survive offline guessing,
    /// and neither this crate nor the component provides one. A password here
    /// produces a file that looks encrypted and falls to a wordlist. Run a real
    /// password KDF first and pass its output.
    ///
    /// # What you get
    ///
    /// A byte string safe to write to disk, and exactly as sensitive as the
    /// identity: whoever can open it holds the identity. Sealing is
    /// deterministic, so the same identity under the same key produces identical
    /// bytes and a stored file does not churn.
    pub fn export_sealed(&mut self, key: &[u8]) -> Result<Vec<u8>, Error> {
        let sealed = self
            .bindings
            .aethel_core_identity()
            .master_identity()
            .call_export_sealed(&mut self.store, self.handle, key)??;
        Ok(sealed)
    }

    /// Open a sealed identity.
    ///
    /// Returns an error for a blob that is malformed, truncated, of an unknown
    /// version, or sealed under a different key. Those are deliberately
    /// indistinguishable: a decryption failure must not tell an attacker which
    /// part they got wrong.
    pub fn open_sealed(sealed: &[u8], key: &[u8]) -> Result<Self, Error> {
        let (mut store, bindings) = component::load()?;

        let handle = bindings
            .aethel_core_identity()
            .master_identity()
            .call_import_sealed(&mut store, sealed, key)??;

        let public_key = bindings
            .aethel_core_identity()
            .master_identity()
            .call_public_key(&mut store, handle)?;

        Ok(Self {
            store,
            bindings,
            handle,
            public_key,
        })
    }
}

/// Verify a signature against a public key.
///
/// A free function, because verification needs only public material. Returns
/// `Ok(false)` for a well-formed signature that does not verify, and an error
/// only when the input could not be processed at all. Those are different
/// answers and collapsing them is how "invalid signature" and "malformed input"
/// become indistinguishable.
///
/// This is the one place in this crate where the wrong idiom silently accepts
/// everything. `verify(..).is_ok()` is true for a signature that did not
/// verify: the `Ok` says the check ran, and the `bool` inside says what it
/// concluded. Use the `bool`.
///
/// ```
/// use aethel_sdk::{verify, Identity};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut identity = Identity::generate()?;
/// let signature = identity.sign(b"a message")?;
///
/// assert!(verify(identity.public_key(), b"a message", &signature)?);
///
/// // A signature that does not verify is Ok(false), not Err.
/// let wrong = verify(identity.public_key(), b"another message", &signature)?;
/// assert!(!wrong);
/// # Ok(())
/// # }
/// ```
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, Error> {
    let (mut store, bindings) = component::load()?;
    let verified = bindings
        .aethel_core_identity()
        .call_verify_signature(&mut store, public_key, message, signature)??;
    Ok(verified)
}

/// Verify an ownership proof against a projection, for a context.
///
/// Takes `aethel-plp-1` wire bytes, as returned by
/// [`ProvenProjection::projection_bytes`] and [`ProvenProjection::proof_bytes`],
/// plus the context the verifier expects. Returns what the component says:
/// `Ok(true)` for a proof that verifies for this projection and context,
/// `Ok(false)` for a well-formed pair that does not verify or was made for a
/// different context, and `Err` only when the bytes cannot be decoded at all.
/// This crate compares nothing itself. As with [`verify`], `.is_ok()` is not
/// the answer; the `bool` is.
///
/// The context is the verifier's own, not something read from the projection:
/// a verifier that takes the context from the sender checks nothing. See
/// [`ProvenProjection`] for what a `true` means and for the 32-byte context
/// limit (hash long contexts first).
pub fn verify_projection_proof(
    projection: &[u8],
    proof: &[u8],
    context: &[u8],
) -> Result<bool, Error> {
    let (mut store, bindings) = component::load()?;
    let verified = bindings
        .aethel_core_identity()
        .call_plp_verify_bytes(&mut store, projection, proof, context)??;
    Ok(verified)
}

/// Verify a signature made under a registered purpose.
///
/// Returns `Ok(false)` for a well-formed signature that does not verify under
/// this purpose, including one made under a different purpose or with plain
/// [`Identity::sign`], and `Err` only for input that cannot be parsed.
pub fn verify_with_purpose(
    public_key: &[u8],
    purpose: &Purpose,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Error> {
    let (mut store, bindings) = component::load()?;
    let verified = bindings
        .aethel_core_identity()
        .call_verify_signature_with_purpose(
            &mut store,
            public_key,
            purpose.as_bytes(),
            message,
            signature,
        )??;
    Ok(verified)
}

/// [`verify_with_purpose`] for typed public verification material and a typed
/// signature. Algorithm labels and lengths are checked first, as in
/// [`verify_typed`].
pub fn verify_typed_with_purpose(
    public_key: &SigPublicKey,
    purpose: &Purpose,
    message: &[u8],
    signature: &Signature,
) -> Result<bool, Error> {
    validate_ml_dsa_65_public_key(public_key)?;
    validate_ml_dsa_65_signature(signature)?;
    verify_with_purpose(
        public_key.as_bytes(),
        purpose,
        message,
        signature.as_bytes(),
    )
}

/// Decode ML-DSA-65 public verification material from a W3C Multikey.
///
/// The Multikey's base58btc encoding and embedded multicodec are decoded by
/// `pqc-sig`. This SDK then requires ML-DSA-65 and its exact public-key
/// length, so callers cannot pass another algorithm's key to [`verify_typed`].
pub fn public_key_from_multibase(multibase: &str) -> Result<SigPublicKey, Error> {
    let public_key = SigPublicKey::from_multibase(SigAlgorithm::MlDsa65, multibase)?;
    validate_ml_dsa_65_public_key(&public_key)?;
    Ok(public_key)
}

/// Verify a typed ML-DSA-65 signature using typed public verification material.
///
/// Algorithm labels and lengths are checked before Aethel's embedded component
/// performs the cryptographic verification. A validly formed signature for a
/// different message or key returns `Ok(false)`, as [`verify`] does.
pub fn verify_typed(
    public_key: &SigPublicKey,
    message: &[u8],
    signature: &Signature,
) -> Result<bool, Error> {
    validate_ml_dsa_65_public_key(public_key)?;
    validate_ml_dsa_65_signature(signature)?;
    verify(public_key.as_bytes(), message, signature.as_bytes())
}
