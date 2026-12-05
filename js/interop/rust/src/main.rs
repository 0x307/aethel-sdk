//! Cross-language fixtures for @0x307/aethel-sdk.
//!
//!   js-interop write  <file>   make a public key, signatures and a projection
//!                              proof in Rust, from public test values
//!   js-interop verify <file>   verify a file the JavaScript SDK made
//!
//! Files are `name=value` lines, values lowercase hex unless noted. Everything
//! here is a public test value: fixed entropy, fixed randomness, no real keys.

use std::collections::HashMap;
use std::fs;
use std::process::ExitCode;

use aethel_sdk::{public_key_from_multibase, verify, verify_projection_proof, verify_with_purpose, Identity, Purpose};

const ENTROPY: &[u8; 32] = b"public test entropy, rust side!!";
const RANDOMNESS: &[u8; 32] = b"public test randomness, rust one";
const MESSAGE: &[u8] = b"aethel interop message";
const CONTEXT: &[u8] = b"interop-challenge-1";
const PURPOSE: &str = "AUTH_LOGIN_V1";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).expect("hex"))
        .collect()
}

fn write(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut identity = Identity::from_entropy(ENTROPY)?;
    let purpose = Purpose::from_name(PURPOSE)?;
    let proven = identity.project_and_prove_at_with_randomness(CONTEXT, RANDOMNESS)?;
    let lines = [
        ("public_key", hex(identity.public_key())),
        ("multibase", identity.public_key_multibase()),
        ("message", hex(MESSAGE)),
        ("signature", hex(&identity.sign(MESSAGE)?)),
        ("purpose", PURPOSE.to_string()),
        ("purpose_signature", hex(&identity.sign_with_purpose(&purpose, MESSAGE)?)),
        ("context", hex(CONTEXT)),
        ("projection", hex(proven.projection_bytes())),
        ("proof", hex(proven.proof_bytes())),
    ];
    let body: String = lines.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
    fs::write(path, body)?;
    println!("wrote {path}");
    Ok(())
}

fn check(name: &str, ok: bool, failures: &mut Vec<String>) {
    println!("{} {name}", if ok { "ok  " } else { "FAIL" });
    if !ok {
        failures.push(name.to_string());
    }
}

fn verify_file(path: &str) -> Result<bool, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(path)?;
    let map: HashMap<&str, &str> = text.lines().filter_map(|l| l.split_once('=')).collect();
    let get = |k: &str| map.get(k).map(|v| v.to_string()).ok_or(format!("missing {k}"));
    let public_key = unhex(&get("public_key")?);
    let message = unhex(&get("message")?);
    let context = unhex(&get("context")?);
    let signature = unhex(&get("signature")?);
    let purpose = Purpose::from_name(&get("purpose")?)?;
    let purpose_signature = unhex(&get("purpose_signature")?);
    let projection = unhex(&get("projection")?);
    let proof = unhex(&get("proof")?);

    let mut failures = Vec::new();
    check("multibase decodes to the public key", public_key_from_multibase(&get("multibase")?)?.as_bytes() == public_key.as_slice(), &mut failures);
    check("plain signature verifies", verify(&public_key, &message, &signature)?, &mut failures);
    check("plain signature fails on another message", !verify(&public_key, b"other", &signature)?, &mut failures);
    check("purpose signature verifies", verify_with_purpose(&public_key, &purpose, &message, &purpose_signature)?, &mut failures);
    check("purpose signature fails under plain verify", !verify(&public_key, &message, &purpose_signature)?, &mut failures);
    check("projection proof verifies at its context", verify_projection_proof(&projection, &proof, &context)?, &mut failures);
    check("projection proof fails at another context", !verify_projection_proof(&projection, &proof, b"another-context")?, &mut failures);
    Ok(failures.is_empty())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let result = match (args.get(1).map(String::as_str), args.get(2)) {
        (Some("write"), Some(path)) => write(path).map(|_| true),
        (Some("verify"), Some(path)) => verify_file(path),
        _ => {
            eprintln!("usage: js-interop write|verify <file>");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
