//! The PLP ownership proof at the SDK boundary.
//!
//! These tests pin what the component answers through this crate's wrappers.
//! They are not a proof of the proof system's soundness: that rests on
//! aethel-core. Each rejection test is paired with a check that the same
//! material verifies unmodified, so a test cannot pass only because
//! verification refuses everything.

#![cfg(not(target_arch = "wasm32"))]

use aethel_sdk::{verify_projection_proof, Identity, ProvenProjection, Verifier};

const ENTROPY_A: &[u8; 32] = b"deterministic entropy for tests!";
const ENTROPY_B: &[u8; 32] = b"a different identity for tests!!";
const CONTEXT: &[u8] = b"login-challenge-7";

fn prove(entropy: &[u8; 32], context: &[u8]) -> ProvenProjection {
    Identity::from_entropy(entropy)
        .expect("identity")
        .project_and_prove_at(context)
        .expect("proven projection")
}

fn check(p: &ProvenProjection, context: &[u8]) -> bool {
    verify_projection_proof(p.projection_bytes(), p.proof_bytes(), context).expect("well-formed")
}

#[test]
fn a_proof_verifies_for_its_projection_and_context() {
    let proven = prove(ENTROPY_A, CONTEXT);
    assert!(check(&proven, CONTEXT));

    // The Verifier method answers the same way as the free function.
    let verifier = Verifier::new().expect("verifier");
    assert!(verifier
        .verify_projection_proof(proven.projection_bytes(), proven.proof_bytes(), CONTEXT)
        .expect("verify"));
    assert!(!verifier
        .verify_projection_proof(proven.projection_bytes(), proven.proof_bytes(), b"other")
        .expect("verify"));
}

#[test]
fn the_typed_projection_matches_the_one_the_proof_was_made_for() {
    let proven = prove(ENTROPY_A, CONTEXT);
    assert_eq!(proven.projection().public_b().len(), 1024);
    assert_eq!(&proven.projection().tau()[..CONTEXT.len()], CONTEXT);
}

#[test]
fn a_proof_fails_for_a_different_context() {
    let proven = prove(ENTROPY_A, CONTEXT);
    assert!(
        check(&proven, CONTEXT),
        "control: verifies for its own context"
    );

    // Differs inside the first 32 bytes, so the padded contexts differ.
    assert!(!check(&proven, b"login-challenge-8"));
    assert!(!check(&proven, b""));
    assert!(!check(&proven, b"x"));
}

#[test]
fn contexts_agreeing_in_the_first_32_bytes_are_the_same_context() {
    // Records aethel-core 0.7.x's K6 limitation as the component answers it,
    // which is why the docs tell callers to hash long contexts. If core fixes
    // this, this test is the one that should change.
    let long_a = [b'a'; 40];
    let mut long_b = long_a;
    long_b[39] = b'b';

    let proven = prove(ENTROPY_A, &long_a);
    assert!(check(&proven, &long_a));
    assert!(
        check(&proven, &long_b),
        "contexts that differ only after byte 32 were told apart: the K6 note in the docs is stale"
    );
}

#[test]
fn a_proof_fails_against_another_identitys_projection() {
    let mine = prove(ENTROPY_A, CONTEXT);
    let theirs = prove(ENTROPY_B, CONTEXT);
    assert!(check(&mine, CONTEXT), "control");
    assert!(check(&theirs, CONTEXT), "control");

    let swapped = verify_projection_proof(theirs.projection_bytes(), mine.proof_bytes(), CONTEXT)
        .expect("well-formed");
    assert!(
        !swapped,
        "a proof verified against another identity's projection"
    );
}

#[test]
fn a_proof_fails_against_a_fresh_projection_of_the_same_identity() {
    // The component ties a proof to the salt that the projection randomness
    // derives, so a second projection at the same context is a different
    // projection and the first proof does not verify for it.
    let mut identity = Identity::from_entropy(ENTROPY_A).expect("identity");
    let first = identity.project_and_prove_at(CONTEXT).expect("first");
    let second = identity.project_and_prove_at(CONTEXT).expect("second");
    assert_ne!(first.projection().salt(), second.projection().salt());
    assert!(check(&first, CONTEXT), "control");
    assert!(check(&second, CONTEXT), "control");

    let crossed = verify_projection_proof(second.projection_bytes(), first.proof_bytes(), CONTEXT)
        .expect("well-formed");
    assert!(!crossed, "a proof verified against a different salt");
}

#[test]
fn the_same_randomness_reproduces_the_same_pair() {
    let mut identity = Identity::from_entropy(ENTROPY_A).expect("identity");
    let rho = [0x5Au8; 32];
    let first = identity
        .project_and_prove_at_with_randomness(CONTEXT, &rho)
        .expect("first");
    let second = identity
        .project_and_prove_at_with_randomness(CONTEXT, &rho)
        .expect("second");
    assert_eq!(first.projection_bytes(), second.projection_bytes());
    assert!(check(&first, CONTEXT));
    assert!(check(&second, CONTEXT));
}

#[test]
fn short_randomness_is_an_error() {
    let mut identity = Identity::from_entropy(ENTROPY_A).expect("identity");
    assert!(identity
        .project_and_prove_at_with_randomness(CONTEXT, &[0u8; 31])
        .is_err());
}

#[test]
fn a_flipped_byte_in_the_proof_never_verifies() {
    let proven = prove(ENTROPY_A, CONTEXT);
    assert!(
        check(&proven, CONTEXT),
        "control: the unflipped proof verifies"
    );

    let len = proven.proof_bytes().len();
    let mut positions = vec![0, 1, 7, len / 4, len / 2, len / 2 + 1, len - 2, len - 1];
    positions.extend((0..len).step_by(len / 16));
    for &pos in &positions {
        for mask in [0x01u8, 0x80] {
            let mut proof = proven.proof_bytes().to_vec();
            proof[pos] ^= mask;
            let answer = verify_projection_proof(proven.projection_bytes(), &proof, CONTEXT);
            assert!(
                !matches!(answer, Ok(true)),
                "proof with byte {pos} xor {mask:#x} verified"
            );
        }
    }
}

#[test]
fn a_flipped_byte_in_the_projection_never_verifies() {
    let proven = prove(ENTROPY_A, CONTEXT);
    let len = proven.projection_bytes().len();
    for pos in [0, 31, 32, 63, 64, len / 2, len - 1] {
        let mut projection = proven.projection_bytes().to_vec();
        projection[pos] ^= 0x01;
        let answer = verify_projection_proof(&projection, proven.proof_bytes(), CONTEXT);
        assert!(
            !matches!(answer, Ok(true)),
            "projection with byte {pos} flipped verified"
        );
    }
}

#[test]
fn garbage_and_truncated_bytes_are_refused_without_panicking() {
    let proven = prove(ENTROPY_A, CONTEXT);
    assert!(check(&proven, CONTEXT), "control");

    let proof = proven.proof_bytes();
    let mut cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0],
        vec![0xFF; 7],
        vec![0u8; proof.len()],
        vec![0xFFu8; proof.len()],
        proof[..proof.len() - 1].to_vec(),
        proof[..proof.len() / 2].to_vec(),
        proof[..8].to_vec(),
        [proof, &[0u8]].concat(),
        [proof, proof].concat(),
    ];
    // Deterministic pseudo-random noise of the right length.
    let mut x = 0x9E37_79B9u32;
    cases.push(
        (0..proof.len())
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect(),
    );
    for bad in &cases {
        let answer = verify_projection_proof(proven.projection_bytes(), bad, CONTEXT);
        assert!(
            !matches!(answer, Ok(true)),
            "{}-byte garbage proof verified",
            bad.len()
        );
    }
    for bad in &cases {
        let answer = verify_projection_proof(bad, proof, CONTEXT);
        assert!(
            !matches!(answer, Ok(true)),
            "{}-byte garbage projection verified",
            bad.len()
        );
    }
}
