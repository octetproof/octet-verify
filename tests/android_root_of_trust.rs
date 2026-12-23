//! `root-of-trust` and `revocation`: what an Android proof's key-attestation
//! chain says about the device's boot state, and Google's revocation list.
//!
//! Uses the real Pixel 9 (StrongBox) proof in `test-vectors/attestation/`, at a
//! fixed instant inside its certificates' validity windows, and the real iOS
//! proof beside it. A chain from an unlocked phone is in the private vectors:
//! no public SDK proof carries one.
#![cfg(feature = "appattest")]

use std::process::Command;

use octet_attest_verify::keyattest::{verify_key_attestation_report, KeyAttestOptions};
use octet_verify::appattest_layer::{
    chain_root_of_trust_checks, push_root_of_trust_checks, verify_attested, AcceptEnvironment, Expectation,
};
use octet_verify::crypto::P256VerifyingKey;
use octet_verify::keys::hardware_pubkey_from_cert_chain;
use octet_verify::navigate::LocationProof;
use octet_verify::prost::Message;
use octet_verify::verify::{verify, AndroidRevocations, Check, Report, Status, VerifyOptions};
use serde_json::Value;

const PIXEL: &[u8] = include_bytes!("../test-vectors/attestation/pixel9-strongbox.bin");
const IOS: &[u8] = include_bytes!("../test-vectors/attestation/ios-appattest.bin");

/// Unix seconds within the Pixel proof's certificate validity windows.
const PINNED_NOW: u64 = 1_785_327_157;

fn decode(bytes: &[u8]) -> LocationProof {
    LocationProof::decode(bytes).unwrap()
}

fn chain(p: &LocationProof) -> Vec<Vec<u8>> {
    p.device_attestation.as_ref().unwrap().certificate_chain.clone()
}

fn key(p: &LocationProof) -> P256VerifyingKey {
    hardware_pubkey_from_cert_chain(&chain(p)).unwrap()
}

fn expectation() -> Expectation {
    Expectation::new("6ZH5F97PWU", "com.octetproof.sample", AcceptEnvironment::Any)
}

fn opts<'a>(
    hw: &'a P256VerifyingKey,
    require_verified_boot: bool,
    android_revocations: Option<&'a AndroidRevocations>,
) -> VerifyOptions<'a> {
    VerifyOptions {
        now_ms: PINNED_NOW as i64 * 1000,
        max_age_s: i64::MAX / 2,
        hardware_pubkey: Some(hw),
        hw_key_source: "certificate_chain",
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
        require_verified_boot,
        android_revocations,
    }
}

fn check<'r>(r: &'r Report, name: &str) -> &'r Check {
    let found: Vec<_> = r.checks.iter().filter(|c| c.name == name).collect();
    assert_eq!(found.len(), 1, "exactly one `{name}` line: {:?}", r.checks.iter().map(|c| c.name).collect::<Vec<_>>());
    found[0]
}

/// The serials of the Pixel chain's certificates, leaf first, as hex.
fn pixel_serials() -> Vec<String> {
    use x509_cert::der::Decode;
    chain(&decode(PIXEL))
        .iter()
        .map(|der| {
            let c = x509_cert::Certificate::from_der(der).unwrap();
            c.tbs_certificate.serial_number.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
        })
        .collect()
}

#[test]
fn a_verified_locked_pixel_passes() {
    let p = decode(PIXEL);
    let hw = key(&p);
    for require in [false, true] {
        let r = verify_attested(&p, &opts(&hw, require, None), &expectation());
        assert_eq!(check(&r, "attestation-root").status, Status::Pass);
        let rot = check(&r, "root-of-trust");
        assert_eq!(rot.status, Status::Pass, "{}", rot.detail);
        assert!(rot.detail.contains("verified boot, bootloader locked"), "{}", rot.detail);
        let rev = check(&r, "revocation");
        assert_eq!((rev.status, rev.detail.as_str()), (Status::NotChecked, "no revocation list supplied"));
        assert!(r.is_valid());
    }
}

#[test]
fn a_listed_certificate_fails_revocation() {
    let p = decode(PIXEL);
    let hw = key(&p);
    let serials = pixel_serials();
    assert!(serials.len() >= 3, "leaf, attestation certificate and at least one CA");

    // Not listed: PASS.
    let other = AndroidRevocations::from_entries([("1234abcd", "REVOKED")]).unwrap();
    let r = verify_attested(&p, &opts(&hw, false, Some(&other)), &expectation());
    let rev = check(&r, "revocation");
    assert_eq!(rev.status, Status::Pass, "{}", rev.detail);

    // The attestation certificate (chain[1]), in any case and with leading
    // zeros, is named.
    let listed = AndroidRevocations::from_entries([(format!("00{}", serials[1].to_uppercase()), "SUSPENDED")]).unwrap();
    let r = verify_attested(&p, &opts(&hw, false, Some(&listed)), &expectation());
    let rev = check(&r, "revocation");
    assert_eq!(rev.status, Status::Fail);
    let named = serials[1].trim_start_matches('0');
    assert!(rev.detail.contains(named) && rev.detail.contains("SUSPENDED"), "{}", rev.detail);
    assert!(!r.is_valid());

    // A CA higher up is caught too.
    let ca = AndroidRevocations::from_entries([(serials[2].as_str(), "REVOKED")]).unwrap();
    let r = verify_attested(&p, &opts(&hw, false, Some(&ca)), &expectation());
    assert_eq!(check(&r, "revocation").status, Status::Fail);
    // The boot state is still reported on a revoked chain.
    assert_eq!(check(&r, "root-of-trust").status, Status::Pass);
}

#[test]
fn nothing_is_read_from_a_chain_that_is_not_this_proofs() {
    // A genuine chain that attests a different key from the one that signed the
    // proof: attestation-root FAILs, so neither line reads the chain.
    let p = decode(PIXEL);
    let wrong = key(&decode(IOS));
    let listed = AndroidRevocations::from_entries([(pixel_serials()[1].as_str(), "REVOKED")]).unwrap();
    for require in [false, true] {
        let r = verify_attested(&p, &opts(&wrong, require, Some(&listed)), &expectation());
        assert_eq!(check(&r, "attestation-root").status, Status::Fail);
        let rot = check(&r, "root-of-trust");
        let want = if require { Status::Fail } else { Status::NotChecked };
        assert_eq!(rot.status, want, "{}", rot.detail);
        assert!(rot.detail.contains("did not verify"), "{}", rot.detail);
        assert_eq!(check(&r, "revocation").status, Status::NotChecked);
    }
}

#[test]
fn ios_and_chainless_proofs() {
    // iOS: Apple attests no boot state. Without App Attest evidence checked, a
    // required verified boot FAILs; NOT-CHECKED otherwise.
    let p = decode(IOS);
    let hw = key(&p);
    let mut r = verify(&p, &opts(&hw, false, None));
    push_root_of_trust_checks(&mut r, &p, PINNED_NOW as i64 * 1000, None, false, None);
    assert_eq!(check(&r, "root-of-trust").status, Status::NotChecked);
    assert!(check(&r, "root-of-trust").detail.contains("iOS"));

    let mut r = verify(&p, &VerifyOptions { require_verified_boot: false, ..opts(&hw, false, None) });
    push_root_of_trust_checks(&mut r, &p, PINNED_NOW as i64 * 1000, None, true, None);
    assert_eq!(check(&r, "root-of-trust").status, Status::Fail);

    // With an App Attest PASS on the report, NOT-CHECKED even when required.
    r.checks.retain(|c| c.name != "root-of-trust" && c.name != "revocation");
    r.checks.push(Check { name: "app-attest", status: Status::Pass, detail: "test".into() });
    push_root_of_trust_checks(&mut r, &p, PINNED_NOW as i64 * 1000, None, true, None);
    let rot = check(&r, "root-of-trust");
    assert_eq!(rot.status, Status::NotChecked, "{}", rot.detail);
    assert!(rot.detail.contains("App Attest passed"), "{}", rot.detail);

    // No chain at all.
    let mut bare = decode(PIXEL);
    bare.device_attestation.as_mut().unwrap().certificate_chain.clear();
    let hw = key(&decode(PIXEL));
    let mut r = verify(&bare, &opts(&hw, false, None));
    push_root_of_trust_checks(&mut r, &bare, 0, None, true, None);
    assert_eq!(check(&r, "root-of-trust").status, Status::Fail);
    assert!(check(&r, "root-of-trust").detail.contains("no key-attestation chain"));
}

#[test]
fn bare_verify_refuses_options_it_cannot_meet() {
    let p = decode(PIXEL);
    let hw = key(&p);
    let list = AndroidRevocations::default();
    let r = verify(&p, &opts(&hw, true, Some(&list)));
    assert_eq!(check(&r, "root-of-trust").status, Status::Fail);
    assert_eq!(check(&r, "revocation").status, Status::Fail);
    // The layer clears both for its core call and reports each once.
    let r = verify_attested(&p, &opts(&hw, true, Some(&list)), &expectation());
    assert_eq!(check(&r, "root-of-trust").status, Status::Pass);
    assert_eq!(check(&r, "revocation").status, Status::Pass);
}

#[test]
fn a_chain_alone_with_the_wrong_challenge_fails_both_lines() {
    let c = chain(&decode(PIXEL));
    let (rot, rev) = chain_root_of_trust_checks(&c, Some(b"not the challenge"), PINNED_NOW, false, None);
    assert_eq!((rot.status, rev.status), (Status::Fail, Status::Fail));
    let (rot, _) = chain_root_of_trust_checks(&c, None, PINNED_NOW, false, None);
    assert_eq!(rot.status, Status::Pass, "{}", rot.detail);
    // Our serial bytes are the crate's own form: its report agrees.
    let list = AndroidRevocations::from_entries([(pixel_serials()[1].as_str(), "REVOKED")]).unwrap();
    let serials = list.serial_bytes();
    let report = verify_key_attestation_report(
        &c,
        PINNED_NOW,
        &KeyAttestOptions {
            expected_challenge: None,
            expected_apps: &[],
            revoked_serials: &serials,
            require_verified_boot: false,
            allow_software: false,
        },
    );
    assert!(report.result.is_err());
}

#[test]
fn the_revocation_list_parses_strictly() {
    let l = AndroidRevocations::from_google_json(
        r#"{"entries":{"6681152659205225093":{"status":"REVOKED","reason":"KEY_COMPROMISE"},"0Ab":{"status":"SUSPENDED"}}}"#,
    )
    .unwrap();
    assert_eq!(l.len(), 2);
    assert_eq!(l.status("6681152659205225093"), Some("REVOKED"));
    assert_eq!(l.status("00ab"), Some("SUSPENDED"));
    assert_eq!(l.status("ab0"), None);
    // An odd-length serial gets its leading zero nibble back.
    assert!(l.serial_bytes().contains(&vec![0x06, 0x68, 0x11, 0x52, 0x65, 0x92, 0x05, 0x22, 0x50, 0x93]));
    assert!(l.serial_bytes().contains(&vec![0xab]));
    assert!(AndroidRevocations::from_google_json(r#"{"entries":{}}"#).unwrap().is_empty());
    for bad in [
        "",
        "[]",
        r#"{"entires":{}}"#,
        r#"{"entries":[]}"#,
        r#"{"entries":{"xyz":{"status":"REVOKED"}}}"#,
        r#"{"entries":{"":{"status":"REVOKED"}}}"#,
        r#"{"entries":{"ab":{}}}"#,
        r#"{"entries":{"ab":{"status":1}}}"#,
    ] {
        assert!(AndroidRevocations::from_google_json(bad).is_err(), "{bad}");
    }
}

// The CLI.

const BIN: &str = env!("CARGO_BIN_EXE_octet-verify");

fn cli(name: &str, args: &[&str]) -> (Option<i32>, Option<Value>) {
    let dir = std::env::temp_dir().join(format!("octet-verify-rot-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let proof = dir.join("pixel.bin");
    std::fs::write(&proof, PIXEL).unwrap();
    let at = (PINNED_NOW * 1000).to_string();
    let out = Command::new(BIN)
        .arg(&proof)
        .args(["--json", "--at", &at, "--max-age-seconds", "1000000000"])
        .args(args)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (out.status.code(), serde_json::from_slice(&out.stdout).ok())
}

fn cli_status(j: &Value, name: &str) -> String {
    j["checks"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap()["status"].as_str().unwrap().into()
}

#[test]
fn the_cli_reads_the_list_and_fails_closed() {
    let dir = std::env::temp_dir().join(format!("octet-verify-rot-lists-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, body: String| {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p.to_str().unwrap().to_owned()
    };
    let clean = write("clean.json", r#"{"entries":{"1234abcd":{"status":"REVOKED"}}}"#.into());
    let hit = write("hit.json", format!(r#"{{"entries":{{"{}":{{"status":"REVOKED"}}}}}}"#, pixel_serials()[1]));
    let broken = write("broken.json", r#"{"entries":"#.into());

    let (code, j) = cli("default", &[]);
    let j = j.unwrap();
    assert_eq!(code, Some(0));
    assert_eq!(cli_status(&j, "root-of-trust"), "PASS");
    assert_eq!(cli_status(&j, "revocation"), "NOT-CHECKED");

    let (code, j) = cli("clean", &["--require-verified-boot", "--android-status", &clean]);
    let j = j.unwrap();
    assert_eq!(code, Some(0));
    assert_eq!((cli_status(&j, "root-of-trust"), cli_status(&j, "revocation")), ("PASS".into(), "PASS".into()));

    let (code, j) = cli("hit", &["--android-status", &hit]);
    assert_eq!(code, Some(1));
    assert_eq!(cli_status(&j.unwrap(), "revocation"), "FAIL");

    // An unreadable list is an error, never an empty list.
    assert_eq!(cli("broken", &["--android-status", &broken]).0, Some(2));
    assert_eq!(cli("missing", &["--android-status", "/nonexistent/status.json"]).0, Some(2));

    // Skipping the attestation layer can't satisfy what was asked for.
    let (code, j) = cli("skip", &["--skip-hardware-attestation", "--require-verified-boot", "--android-status", &clean]);
    let j = j.unwrap();
    assert_eq!(code, Some(1));
    assert_eq!((cli_status(&j, "root-of-trust"), cli_status(&j, "revocation")), ("FAIL".into(), "FAIL".into()));
    let _ = std::fs::remove_dir_all(&dir);
}
