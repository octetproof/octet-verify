//! The crypto policy: `--accept-alg`, `--deny-alg` and `--min-binding-version`.
//!
//! A signed synthetic v4 proof (the first semantic-binding-v4 golden vector,
//! as in `semantic_binding_v4.rs`) for the binding minimum and the device's
//! P-256 stage signatures; the real Pixel 9 proof, under `--features
//! appattest`, for an attestation chain's algorithms. The default policy adds
//! no line, so output without these flags is unchanged.

use std::fs;
use std::path::Path;
use std::process::Command;

use octet_verify::crypto::sha256;
use octet_verify::navigate::{
    proof_region::Region, DeviceAttestation, DeviceIntegrityVerdict, EllipseRegion, LatLon, LocationProof,
    ProofRegion, RegionRef, StageAttestation,
};
use octet_verify::prost::Message;
use octet_verify::sigalg::{AlgPolicy, CryptoPolicy, SigAlg};
use octet_verify::verify::{crypto_policy_checks, verify, Status, VerifyOptions};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_octet-verify");
const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/semantic-binding-v4/vectors.json");
const LICENSE_A: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

fn signed_stage(sk: &SigningKey, name: &str, data_hash: Vec<u8>, prev: Option<Vec<u8>>) -> StageAttestation {
    let mut m = Vec::new();
    m.extend_from_slice(name.as_bytes());
    m.extend_from_slice(&data_hash);
    m.extend_from_slice(&0i64.to_be_bytes());
    if let Some(p) = &prev {
        m.extend_from_slice(p);
    }
    let sig: Signature = sk.sign(&m);
    StageAttestation { stage: name.into(), timestamp_ms: 0, data_hash, signature: sig.to_bytes().to_vec(), previous_hash: prev }
}

/// (signed proof for the `v4_disc_inside` vector, SEC1 key). The semanticFields
/// stage hash is the vector's pinned v4 stage hash.
fn signed_proof() -> (LocationProof, Vec<u8>) {
    let doc: Value = serde_json::from_str(&fs::read_to_string(VECTORS).unwrap()).unwrap();
    let v = &doc["vectors"][0];
    assert_eq!(v["name"], "v4_disc_inside");
    let inp = &v["input"];
    let c = &inp["claimed_region"];
    assert_eq!(c["kind"], "ellipse");

    let sk = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let commitment = hex::decode(inp["commitment_hex"].as_str().unwrap()).unwrap();
    let nullifier = vec![0x1Au8; 32];
    let s0 = signed_stage(&sk, "spoofDetection", sha256(b"verdict").to_vec(), None);
    let sem = hex::decode(v["signed"]["stage_hash_hex"].as_str().unwrap()).unwrap();
    let s1 = signed_stage(&sk, "semanticFields", sem, Some(s0.data_hash.clone()));
    let s2 = signed_stage(&sk, "commitment", sha256(&commitment).to_vec(), Some(s1.data_hash.clone()));
    let s3 = signed_stage(&sk, "nullifier", sha256(&nullifier).to_vec(), Some(s2.data_hash.clone()));
    let concat: Vec<u8> = [&s0, &s1, &s2, &s3].iter().flat_map(|s| s.signature.clone()).collect();
    let asm = signed_stage(&sk, "proofAssembly", sha256(&concat).to_vec(), Some(s3.data_hash.clone()));

    let proof = LocationProof {
        id: "semantic-binding-v4".into(),
        spoofing_verdict: inp["spoofing_verdict"].as_i64().unwrap() as i32,
        level: inp["level"].as_i64().unwrap() as i32,
        position_commitment: commitment,
        nullifier,
        claimed_region: Some(ProofRegion {
            region: Some(Region::Ellipse(EllipseRegion {
                center: Some(LatLon { latitude: c["lat"].as_f64().unwrap(), longitude: c["lon"].as_f64().unwrap() }),
                semi_major_m: c["semi_major_m"].as_f64().unwrap(),
                semi_minor_m: c["semi_minor_m"].as_f64().unwrap(),
                heading_deg: c["heading_deg"].as_f64().unwrap(),
            })),
        }),
        location_verdict: inp["location_verdict"].as_i64().unwrap() as i32,
        query_region: Some(RegionRef {
            region_type: v["query_region"]["region_type"].as_u64().unwrap() as u32,
            region_id: hex::decode(v["query_region"]["region_id_hex"].as_str().unwrap()).unwrap(),
        }),
        device_attestation: Some(DeviceAttestation {
            integrity_verdict: Some(DeviceIntegrityVerdict {
                status: inp["integrity_status"].as_i64().unwrap() as i32,
                ..Default::default()
            }),
            ..Default::default()
        }),
        committed_license_id: LICENSE_A.into(),
        stage_attestations: vec![s0, s1, s2, s3, asm],
        platform: "ios".into(),
        ..Default::default()
    };
    (proof, sk.verifying_key().to_encoded_point(false).as_bytes().to_vec())
}

fn run(dir: &Path, bytes: &[u8], extra: &[&str]) -> (Option<i32>, Value) {
    run_env(dir, bytes, extra, &[])
}

/// [`run`] with these policy variables set (and no others inherited).
fn run_env(dir: &Path, bytes: &[u8], extra: &[&str], vars: &[(&str, &str)]) -> (Option<i32>, Value) {
    fs::write(dir.join("proof.bin"), bytes).unwrap();
    let out = Command::new(BIN)
        .env_remove("OCTET_VERIFY_DENY_ALG")
        .env_remove("OCTET_VERIFY_ACCEPT_ALG")
        .env_remove("OCTET_VERIFY_MIN_BINDING_VERSION")
        .envs(vars.iter().copied())
        .arg(dir.join("proof.bin"))
        .args(["--hardware-pubkey", dir.join("hw.pubkey").to_str().unwrap(), "--max-age-seconds", "999999999999", "--json"])
        .args(extra)
        .output()
        .unwrap();
    (out.status.code(), serde_json::from_slice(&out.stdout).unwrap_or(Value::Null))
}

fn check<'a>(j: &'a Value, name: &str) -> &'a Value {
    j["checks"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap_or_else(|| panic!("no {name} check in {j}"))
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("octet-verify-policy-{tag}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}


fn names(j: &Value) -> Vec<String> {
    j["checks"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap().to_owned()).collect()
}

#[test]
fn the_default_policy_adds_nothing() {
    let (proof, sec1) = signed_proof();
    let dir = tmpdir("default");
    fs::write(dir.join("hw.pubkey"), &sec1).unwrap();
    let (code, j) = run(&dir, &proof.encode_to_vec(), &[]);
    assert_eq!(code, Some(0), "{j}");
    let n = names(&j);
    assert!(!n.iter().any(|c| c == "algorithm-policy" || c == "binding-version"), "{n:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_binding_minimum() {
    let (proof, sec1) = signed_proof();
    let dir = tmpdir("binding");
    fs::write(dir.join("hw.pubkey"), &sec1).unwrap();
    let bytes = proof.encode_to_vec();
    for min in ["1", "4"] {
        let (code, j) = run(&dir, &bytes, &["--min-binding-version", min]);
        assert_eq!(code, Some(0), "{j}");
        assert_eq!(check(&j, "binding-version")["status"], "PASS", "{j}");
        assert!(check(&j, "binding-version")["detail"].as_str().unwrap().contains("v4"), "{j}");
    }
    // Repeated: the highest minimum wins.
    let (_, j) = run(&dir, &bytes, &["--min-binding-version", "4", "--min-binding-version", "2"]);
    assert!(check(&j, "binding-version")["detail"].as_str().unwrap().contains("minimum v4"), "{j}");

    // A tampered semantic field matches no version: FAIL, not "older".
    let mut edited = proof.clone();
    edited.level += 1;
    let (code, j) = run(&dir, &edited.encode_to_vec(), &["--min-binding-version", "1"]);
    assert_eq!(code, Some(1), "{j}");
    assert_eq!(check(&j, "binding-version")["status"], "FAIL");
    assert!(check(&j, "binding-version")["detail"].as_str().unwrap().contains("no semantic binding version"), "{j}");

    // No semanticFields stage at all.
    let mut bare = proof.clone();
    bare.stage_attestations.retain(|s| s.stage != "semanticFields");
    let (_, j) = run(&dir, &bare.encode_to_vec(), &["--min-binding-version", "1"]);
    assert_eq!(check(&j, "binding-version")["status"], "FAIL", "{j}");

    for bad in ["0", "5", "v4", ""] {
        assert_eq!(run(&dir, &bytes, &["--min-binding-version", bad]).0, Some(2), "{bad:?}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_algorithm_policy_on_a_device_proof() {
    let (proof, sec1) = signed_proof();
    let dir = tmpdir("algs");
    fs::write(dir.join("hw.pubkey"), &sec1).unwrap();
    let bytes = proof.encode_to_vec();

    let (code, j) = run(&dir, &bytes, &["--deny-alg", "rsa-pkcs1v15-sha256,ed25519"]);
    assert_eq!(code, Some(0), "{j}");
    let c = check(&j, "algorithm-policy");
    assert_eq!(c["status"], "PASS");
    assert!(c["detail"].as_str().unwrap().contains("ecdsa-p256-sha256"), "{j}");

    let (code, j) = run(&dir, &bytes, &["--deny-alg", "ecdsa-p256-sha256"]);
    assert_eq!(code, Some(1), "{j}");
    assert_eq!(check(&j, "algorithm-policy")["status"], "FAIL");

    // An accept list without P-256 refuses the device signatures too.
    let (code, j) = run(&dir, &bytes, &["--accept-alg", "ed25519"]);
    assert_eq!(code, Some(1), "{j}");
    assert_eq!(check(&j, "algorithm-policy")["status"], "FAIL");
    let (code, _) = run(&dir, &bytes, &["--accept-alg", "ed25519", "--accept-alg", "ecdsa-p256-sha256"]);
    assert_eq!(code, Some(0));

    for bad in [&["--deny-alg", "rsa"][..], &["--deny-alg", ","], &["--accept-alg", "ECDSA-P256-SHA256"]] {
        assert_eq!(run(&dir, &bytes, bad).0, Some(2), "{bad:?}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_policy_from_the_environment() {
    let (proof, sec1) = signed_proof();
    let dir = tmpdir("env");
    fs::write(dir.join("hw.pubkey"), &sec1).unwrap();
    let bytes = proof.encode_to_vec();

    let (code, j) = run_env(&dir, &bytes, &[], &[("OCTET_VERIFY_DENY_ALG", "ecdsa-p256-sha256")]);
    assert_eq!(code, Some(1), "{j}");
    assert_eq!(check(&j, "algorithm-policy")["status"], "FAIL");
    let (code, j) = run_env(&dir, &bytes, &[], &[("OCTET_VERIFY_MIN_BINDING_VERSION", "4")]);
    assert_eq!(code, Some(0), "{j}");
    assert_eq!(check(&j, "binding-version")["status"], "PASS");

    // A deny from either refuses; a flag cannot lift an environment deny.
    let deny = [("OCTET_VERIFY_DENY_ALG", "ecdsa-p256-sha256")];
    let (code, _) = run_env(&dir, &bytes, &["--accept-alg", "ecdsa-p256-sha256"], &deny);
    assert_eq!(code, Some(1));
    let (code, _) = run_env(&dir, &bytes, &["--deny-alg", "ecdsa-p256-sha256"], &[("OCTET_VERIFY_DENY_ALG", "ed25519")]);
    assert_eq!(code, Some(1));
    // The highest minimum wins.
    let (_, j) = run_env(&dir, &bytes, &["--min-binding-version", "2"], &[("OCTET_VERIFY_MIN_BINDING_VERSION", "4")]);
    assert!(check(&j, "binding-version")["detail"].as_str().unwrap().contains("minimum v4"), "{j}");

    // Empty is unset: no policy lines.
    let (code, j) = run_env(&dir, &bytes, &[], &[("OCTET_VERIFY_DENY_ALG", " "), ("OCTET_VERIFY_ACCEPT_ALG", "")]);
    assert_eq!(code, Some(0), "{j}");
    assert!(!names(&j).iter().any(|c| c == "algorithm-policy"), "{j}");

    // An invalid value is a usage error, never ignored.
    for (var, bad) in [
        ("OCTET_VERIFY_DENY_ALG", "rsa"),
        ("OCTET_VERIFY_ACCEPT_ALG", ","),
        ("OCTET_VERIFY_MIN_BINDING_VERSION", "5"),
    ] {
        assert_eq!(run_env(&dir, &bytes, &[], &[(var, bad)]).0, Some(2), "{var}={bad:?}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_library_reports_what_it_verified() {
    let (proof, sec1) = signed_proof();
    let hw = octet_verify::crypto::P256VerifyingKey::from_sec1_bytes(&sec1).unwrap();
    let opts = VerifyOptions {
        now_ms: 0,
        max_age_s: i64::MAX / 2,
        hardware_pubkey: Some(&hw),
        hw_key_source: "test",
        expect_region: None,
        expect_region_type: None,
        expect_region_contains: None,
        expect_region_contains_height_m: None,
        session_nonce: None,
        require_session_binding: false,
        require_schema_v2: false,
        require_attestation: false,
        allow_unbound_app_attest: false,
        require_verdict: None,
        validation_window: None,
        require_private_claims: false,
        require_verified_boot: false,
        android_revocations: None,
    };
    let mut r = verify(&proof, &opts);
    assert_eq!(r.binding_version(), Some(4));
    assert_eq!(r.signature_algorithms(), vec![SigAlg::EcdsaP256Sha256]);
    assert!(crypto_policy_checks(&r, &CryptoPolicy::default()).is_empty());

    // What a layer records counts too.
    r.record_algorithms(&[SigAlg::RsaPkcs1v15Sha256]);
    let policy = CryptoPolicy {
        algorithms: AlgPolicy::from_names(None::<&[&str]>, &["rsa-pkcs1v15-sha256"]).unwrap(),
        min_binding_version: Some(4),
    };
    let lines = crypto_policy_checks(&r, &policy);
    assert_eq!(lines.iter().map(|c| (c.name, c.status)).collect::<Vec<_>>(),
        vec![("algorithm-policy", Status::Fail), ("binding-version", Status::Pass)]);
    assert!(lines[0].detail.contains("rsa-pkcs1v15-sha256"), "{}", lines[0].detail);
}

/// The Pixel 9's chain is P-256 under Google's EC root: its links are recorded,
/// so a policy refusing P-384/SHA-384 refuses the proof, and one refusing RSA
/// does not.
#[cfg(feature = "appattest")]
#[test]
fn an_attestation_chains_algorithms_count() {
    const PIXEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/attestation/pixel9-strongbox.bin");
    let at = (1_785_327_157u64 * 1000).to_string();
    let cli = |extra: &[&str]| {
        let out = Command::new(BIN)
            .arg(PIXEL)
            .args(["--json", "--at", &at, "--max-age-seconds", "1000000000"])
            .args(extra)
            .output()
            .unwrap();
        (out.status.code(), serde_json::from_slice::<Value>(&out.stdout).unwrap())
    };
    let (code, j) = cli(&["--deny-alg", "rsa-pkcs1v15-sha256,rsa-pkcs1v15-sha384"]);
    assert_eq!(code, Some(0), "{j}");
    assert_eq!(check(&j, "attestation-root")["status"], "PASS");
    let c = check(&j, "algorithm-policy");
    assert_eq!(c["detail"], "every algorithm used is accepted (ecdsa-p256-sha256, ecdsa-p384-sha384)", "{j}");

    let (code, j) = cli(&["--deny-alg", "ecdsa-p384-sha384"]);
    assert_eq!(code, Some(1), "{j}");
    assert_eq!(check(&j, "algorithm-policy")["status"], "FAIL");

    // Skipping the attestation layer leaves only the device's own signatures.
    let (_, j) = cli(&["--deny-alg", "ecdsa-p384-sha384", "--skip-hardware-attestation"]);
    assert_eq!(check(&j, "algorithm-policy")["status"], "PASS", "{j}");
}
