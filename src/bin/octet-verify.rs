//! `octet-verify` — independent CLI verifier for Octet `LocationProof` artifacts.
//!
//! Reads a binary-encoded `octet.proof.LocationProof` (or, with
//! `--envelope`, an `octet.attest.ContinuousProofEnvelope`) from a file or
//! stdin, checks its authenticity and integrity, and prints a per-check report.
//!
//! Exit codes: 0 = valid · 1 = invalid (a check failed) · 2 = usage/IO/decode.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use octet_verify::attest::ContinuousProofEnvelope;
use octet_verify::crypto::P256VerifyingKey;
use octet_verify::navigate::LocationProof;
use octet_verify::prost::Message;
use octet_verify::verify::{verify, verify_transport, Report, Status, ValidationWindow, VerifyOptions};
use octet_verify::{keys, verify as verify_mod};

const DEFAULT_MAX_AGE_S: i64 = 300;

#[derive(Default)]
struct Args {
    path: Option<String>,
    hardware_pubkey: Option<String>,
    ed25519_pubkey: Option<String>,
    envelope: bool,
    max_age_s: Option<i64>,
    /// `--at <time>`: judge the time-dependent checks at this instant (Unix ms)
    /// instead of the wall clock.
    at_ms: Option<i64>,
    /// `--window <from>/<to>`: historical validation window (see
    /// [`ValidationWindow`]). Mutually exclusive with `--at`.
    validation_window: Option<ValidationWindow>,
    nullifier_store: Option<String>,
    expect_region: Option<String>,
    expect_region_type: Option<String>,
    expect_region_contains: Option<(f64, f64, Option<f64>)>,
    /// Expected **queried region**: assert the proof's bound `query_region`
    /// equals the reference for this region, so its signed verdict answers
    /// `within(this region)`. Uses the one canonical digest ([`query_region_ref`]).
    /// Specs: `earth`, `country:AT`, `subdivision:US-NY`, `disc:<lat>,<lon>,<r_m>`,
    /// `ellipse:<lat>,<lon>,<semi_major_m>,<semi_minor_m>,<heading_deg>`.
    expect_query_region: Option<String>,
    /// Expected **committed licence** (semantic-binding v4): assert the proof
    /// commits to exactly this licence id, a canonical lowercase hyphenated UUID.
    /// Compared byte for byte; FAILS when the proof commits to no licence.
    expect_license: Option<String>,
    session_nonce: Option<Vec<u8>>,
    require_session_binding: bool,
    /// Caller metadata: the presenter manifest (`--caller-manifest`), content
    /// files per key (`--content <key>=<file>`), and the relying party's
    /// requirements (`--require-content`, `--require-content-all`,
    /// `--require-caller-metadata`).
    caller_manifest: Option<String>,
    content: Vec<(String, String)>,
    require_content: Vec<String>,
    require_content_all: bool,
    require_caller_metadata: bool,
    require_schema_v2: bool,
    require_attestation: bool,
    /// `--allow-unbound-app-attest`: accept a legacy nonce-only iOS assertion as WARN.
    allow_unbound_app_attest: bool,
    /// `--require-verdict verified|plausible`: minimum signed spoofing-verdict tier.
    require_verdict: Option<verify_mod::RequiredVerdict>,
    /// `--require-private-claims`: a device-centred city, disc or box claim FAILs.
    require_private_claims: bool,
    /// `--require-verified-boot`: an Android chain must show verified boot and a
    /// locked bootloader (`root-of-trust` FAILs otherwise, instead of WARN).
    require_verified_boot: bool,
    /// `--android-status <file|https-url>`: Google's key-attestation revocation
    /// list, loaded once while parsing the arguments.
    android_revocations: Option<octet_verify::verify::AndroidRevocations>,
    /// `--accept-alg`, `--deny-alg`, `--min-binding-version`: refused
    /// signature algorithms and the oldest accepted semantic binding.
    crypto_policy: octet_verify::sigalg::CryptoPolicy,
    app_attest_config: Option<String>,
    /// Out-of-band App Attest **enrolment bundle**: recovers the attested key
    /// so an assertion-only iOS proof (one carrying no attestation object — the
    /// steady state) can reach `app-attest` PASS via the cached-key path instead of
    /// NOT-CHECKED. Requires `--app-attest-config`. JSON (`v:1`/`v:2`) or proto form.
    app_attest_enrolment_bundle: Option<String>,
    /// `--app-attest-window <lower|leaf>/<upper>`: date-check the App Attest chain
    /// over a caller-given window, as `(lower_ms, upper_ms)`; `None` lower = the
    /// leaf's notBefore. Requires `--app-attest-config`.
    app_attest_window: Option<(Option<i64>, i64)>,
    /// Expected Android app identity `(package_name, signing_cert_sha256)` for the
    /// key-attestation `attestationApplicationId` binding ( rec: bind the
    /// Android chain to a specific app, not just "some app"). Parsed from
    /// `--android-app-identity <package>,<cert_sha256_hex>`, repeatable: the chain
    /// must match ONE of the listed identities in full (package AND its cert).
    android_app_identities: Vec<(String, [u8; 32])>,
    skip_hardware_attestation: bool,
    /// Online Play Integrity (, feature `playintegrity`): the first-party
    /// decode endpoint base URL, the verifier's own decode-scoped service token,
    /// and the expected Android package. All three required to run the check;
    /// absent ⇒ `play-integrity` NOT-CHECKED. `integrity_max_age_s` is the age
    /// limit for a token tied to the signing key (default 3,900 s); a token with
    /// no tie gets `--max-age-seconds`, or this value if lower.
    integrity_decode_url: Option<String>,
    integrity_decode_token: Option<String>,
    integrity_package: Option<String>,
    integrity_max_age_s: Option<i64>,
    json: bool,
}

fn main() -> ExitCode {
    // Subcommand dispatch. `fetch`/`watch`/`range` go to the backend client
    // (feature = "net"); anything else — including a bare file path — stays the
    // existing local-file verifier, whose logic below is unchanged.
    let argv: Vec<String> = std::env::args().collect();
    match argv.get(1).map(String::as_str) {
        Some("fetch") | Some("watch") | Some("range") => return backend_dispatch(&argv[1..]),
        Some("browser-verdict") => return browser_dispatch(&argv[2..]),
        Some("tlog") => return tlog_dispatch(&argv[2..]),
        _ => {}
    }
    local_main()
}

fn local_main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}\n\nrun `octet-verify --help` for usage");
            return ExitCode::from(2);
        }
    };

    match run(&args) {
        Ok(report) => {
            if args.json {
                print_json(&report);
            } else {
                print_human(&report);
            }
            exit_code(&report)
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &Args) -> anyhow::Result<Report> {
    let bytes = read_input(args.path.as_deref())?;

    // Unwrap the transport envelope if asked; otherwise the input is a bare proof.
    type Unwrapped = (Vec<u8>, Option<Vec<u8>>, Option<octet_verify::replay::ReplayControl>);
    let (proof_bytes, transport_sig, replay_control): Unwrapped = if args.envelope {
        let env = ContinuousProofEnvelope::decode(&*bytes)
            .map_err(|e| anyhow::anyhow!("failed to decode ContinuousProofEnvelope: {e}"))?;
        let rc = env.replay_control.map(octet_verify::replay::ReplayControl::from);
        (env.proof_bytes, Some(env.proof_signature), rc)
    } else {
        (bytes, None, None)
    };

    let proof = LocationProof::decode(&*proof_bytes)
        .map_err(|e| anyhow::anyhow!("failed to decode LocationProof: {e}"))?;

    // Resolve the hardware key: explicit flag wins, else the proof's chain.
    let (hw_key, hw_source) = resolve_hardware_key(&proof, args.hardware_pubkey.as_deref())?;

    let now_ms = validation_now_ms(args.at_ms, args.validation_window);

    let opts = VerifyOptions {
        now_ms,
        max_age_s: args.max_age_s.unwrap_or(DEFAULT_MAX_AGE_S),
        hardware_pubkey: hw_key.as_ref(),
        hw_key_source: &hw_source,
        expect_region: args.expect_region.as_deref(),
        expect_region_type: args.expect_region_type.as_deref(),
        expect_region_contains: args.expect_region_contains.map(|(lat, lon, _)| (lat, lon)),
        expect_region_contains_height_m: args.expect_region_contains.and_then(|p| p.2),
        session_nonce: args.session_nonce.as_deref(),
        require_session_binding: args.require_session_binding,
        require_schema_v2: args.require_schema_v2,
        // Cleared for the core call: the CLI appends the attestation checks below
        // and re-applies --require-attestation once, afterward.
        require_attestation: false,
        allow_unbound_app_attest: args.allow_unbound_app_attest,
        require_verdict: args.require_verdict,
        validation_window: args.validation_window,
        require_private_claims: args.require_private_claims,
        require_verified_boot: false,
        android_revocations: None,
    };

    let mut report = verify(&proof, &opts);

    // Wire-format guard: reject a proof that smuggles a duplicate of a
    // non-repeated proto field (prost silently keeps the last value).
    report.checks.push(wire_check(&proof_bytes));

    // Caller metadata: content the integrator bound into the proof, checked
    // against the callerMetadata stage when a manifest / content is presented.
    if let Some(r) = caller_metadata_check(&proof, args)? {
        report.add_caller_metadata(r);
    }

    // Replay-control binding: in --envelope mode, bind the envelope's
    // replay_control to the signed proof (same check the backend-fetch path
    // runs). A bare proof carries no envelope, so the check applies only here; a
    // v1 envelope (no replay_control) reports NOT-CHECKED.
    if args.envelope {
        report
            .checks
            .push(octet_verify::replay::check_replay_binding(&proof, replay_control.as_ref(), args.require_schema_v2));
    }

    // Ed25519 transport signature (only meaningful in --envelope mode).
    if let Some(sig) = &transport_sig {
        match &args.ed25519_pubkey {
            Some(p) => {
                let vk = keys::load_ed25519_pubkey(&PathBuf::from(p))?;
                report.checks.push(verify_transport(&proof_bytes, sig, &vk));
            }
            None => report.checks.push(verify_mod::Check {
                name: "ed25519-transport",
                status: Status::NotChecked,
                detail: "envelope carries a transport signature but no --ed25519-pubkey was given".into(),
            }),
        }
    }

    // Optional cross-run replay detection.
    if let Some(store) = &args.nullifier_store {
        report.checks.push(replay_check(store, &proof.nullifier)?);
    }

    // Offline hardware-attestation layer: App Attest, the Android key-attestation
    // chain, and the field-2 device-key signature. `--skip-hardware-attestation`
    // scopes an `appattest` build to core verification only (e.g. triaging a
    // legacy or synthetic proof that carries no real attestation chain).
    if !args.skip_hardware_attestation {
        // Optional offline App Attest verification (feature `appattest`). Expected
        // app identity comes from the shared octet-attest-verify TOML config — one
        // location, nothing hardcoded.
        if let Some(cfg_path) = &args.app_attest_config {
            #[cfg(feature = "appattest")]
            report.checks.extend(appattest_from_config(
                &proof,
                cfg_path,
                args.app_attest_enrolment_bundle.as_deref(),
                hw_key.as_ref().map(|vk| vk.to_sec1_bytes()).as_deref(),
                assertion_policy(args.require_attestation, args.allow_unbound_app_attest),
                args.app_attest_window,
            )?);
            #[cfg(not(feature = "appattest"))]
            {
                let _ = cfg_path;
                report.checks.push(verify_mod::Check {
                    name: "app-attest",
                    status: Status::NotChecked,
                    detail: "--app-attest-config given but this binary was built without the `appattest` feature".into(),
                });
            }
        } else {
            // No --app-attest-config: still surface `app-attest` as NOT-CHECKED so
            // it is never silently *absent* on an `appattest` build ( rec) —
            // an iOS proof otherwise shows no app-attest line at all here. A
            // default build has no App Attest surface, so this is feature-gated.
            #[cfg(feature = "appattest")]
            report.checks.push(verify_mod::Check {
                name: "app-attest",
                status: Status::NotChecked,
                detail: "no --app-attest-config supplied; App Attest evidence not checked".into(),
            });
        }

        // Android key-attestation chain → Google root, plus the field-2 device-key
        // signature (feature `appattest`). Both need no config — only the proof and
        // the resolved hardware key — so they run whenever the feature is built.
        // verify() omits its NOT-CHECKED placeholders under this feature (cfg-gated
        // there), so the layer is the sole source of these verdicts.
        #[cfg(feature = "appattest")]
        {
            // iOS proofs (no cert chain) report attestation-root NOT-CHECKED and
            // rely on the app-attest check above instead.
            let pubkey_sec1 = hw_key.as_ref().map(|vk| vk.to_sec1_bytes());
            //: bind the Android chain to the expected app identity when
            // supplied (--android-app-identity), so it attests THIS app, not just
            // "some key from some app". Repeating the flag accepts any ONE of the
            // listed identities in full; none keeps the hardware-root-only check.
            let expected_apps: Vec<_> = args.android_app_identities.iter().map(|(pkg, cert)| {
                octet_verify::appattest_layer::ExpectedAppIdentity {
                    package_name: pkg.clone(),
                    signing_cert_sha256: *cert,
                }
            }).collect();
            report
                .checks
                .push(octet_verify::appattest_layer::attestation_root_check_for(
                    &proof,
                    now_ms,
                    args.validation_window,
                    &expected_apps,
                    pubkey_sec1.as_deref(), // always bind the attested leaf to the signing key
                ));

            octet_verify::appattest_layer::push_device_signature_check(&mut report, &proof, pubkey_sec1.as_deref());
        }
    }
    push_root_of_trust(
        &mut report,
        &proof,
        now_ms,
        args.validation_window,
        args.require_verified_boot,
        args.android_revocations.as_ref(),
        !args.skip_hardware_attestation,
    );

    // Online Play Integrity (, feature `playintegrity`): opt-in networked check
    // against the decode endpoint. A separate signal — it does NOT feed
    // is_attested() (that is hardware-key attestation); a FAIL here rejects the
    // proof, NOT-CHECKED does not.
    #[cfg(feature = "playintegrity")]
    report.checks.extend(play_integrity_from_cfg(
        &proof,
        report.committed_license(),
        args.integrity_decode_url.as_deref(),
        args.integrity_decode_token.as_deref(),
        args.integrity_package.as_deref(),
        args.integrity_max_age_s,
        args.max_age_s.unwrap_or(DEFAULT_MAX_AGE_S),
        now_ms,
    ));
    #[cfg(not(feature = "playintegrity"))]
    if args.integrity_decode_url.is_some()
        || args.integrity_decode_token.is_some()
        || args.integrity_package.is_some()
    {
        report.checks.push(verify_mod::Check {
            name: "play-integrity",
            status: Status::NotChecked,
            detail: "--integrity-* given but this binary was built without the `playintegrity` feature".into(),
        });
    }

    // Fail-closed when attestation is required. Enforced here — after all
    // attestation checks are appended and OUTSIDE the `!skip_hardware_attestation`
    // block — so it runs on every build and cannot be bypassed by
    // --skip-hardware-attestation (skip ⇒ no attestation checks ⇒ is_attested()
    // false ⇒ FAIL). The core verify() call above ran with require_attestation
    // cleared (below), so this is the single evaluation point on the CLI path.
    if args.require_attestation {
        let c = verify_mod::require_attestation_check(&report);
        report.checks.push(c);
    }

    //: --expect-query-region — assert the proof's bound query region equals the
    // reference for the region the operator names, via the one canonical digest.
    if let Some(spec) = args.expect_query_region.as_deref() {
        let check = query_region_match_check(spec, &report);
        let matched = check.status == Status::Pass;
        report.checks.push(check);
        // A cell-set query the operator supplied: check the signed answer against
        // the claim, one-sided (the position itself is not committed).
        if matched {
            use octet_verify::navigate::{proof_region::Region, ProofRegion};
            if let Ok(ProofRegion { region: Some(Region::CellSet(set)) }) = parse_query_region_spec(spec) {
                report.checks.push(verify_mod::cell_set_consistency_check(&proof, &report, &set.cell_ids));
            }
        }
    }

    // --expect-license: assert the proof commits (v4) to exactly this licence.
    if let Some(want) = args.expect_license.as_deref() {
        report.checks.push(license_match_check(want, &report));
    }

    // Last, once every layer has verified (and recorded) its signatures.
    let policy_checks = verify_mod::crypto_policy_checks(&report, &args.crypto_policy);
    report.checks.extend(policy_checks);

    Ok(report)
}

/// The `algorithm-policy` line for the browser-verdict and tlog commands:
/// `None` for a default policy, so their output is unchanged without one.
#[cfg(feature = "browser")]
fn browser_algorithm_policy_check(
    policy: &octet_verify::sigalg::AlgPolicy,
    used: &[octet_verify::sigalg::SigAlg],
) -> Option<octet_verify::browser::BrowserCheck> {
    use octet_verify::browser::{BrowserCheck, BrowserStatus};
    if policy.is_default() {
        return None;
    }
    let names = used.iter().map(|a| a.name()).collect::<Vec<_>>().join(", ");
    let (status, detail) = match policy.first_refused(used) {
        Some(a) => (BrowserStatus::Failed, format!("verified with {a}, which the algorithm policy refuses (used: {names})")),
        None if used.is_empty() => (BrowserStatus::NotChecked, "no signature was verified".to_string()),
        None => (BrowserStatus::Verified, format!("every algorithm used is accepted ({names})")),
    };
    Some(BrowserCheck { name: "algorithm-policy", status, detail })
}

/// `--accept-alg <names>`, `--deny-alg <names>` (comma-separated, repeatable)
/// and `--min-binding-version <1-4>`, into `policy`. Unknown names, an empty
/// list and a version outside 1-4 are errors.
fn apply_crypto_flag(policy: &mut octet_verify::sigalg::CryptoPolicy, flag: &str, value: &str) -> Result<(), String> {
    use octet_verify::sigalg::SigAlg;
    let names = || -> Result<Vec<SigAlg>, String> {
        let algs = value
            .split(',')
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(|n| n.parse::<SigAlg>().map_err(|e| format!("{flag}: {e}")))
            .collect::<Result<Vec<_>, _>>()?;
        if algs.is_empty() {
            return Err(format!("{flag} needs at least one algorithm name"));
        }
        Ok(algs)
    };
    match flag {
        "--deny-alg" => {
            for a in names()? {
                policy.algorithms.deny(a);
            }
        }
        "--accept-alg" => {
            for a in names()? {
                policy.algorithms.accept(a);
            }
        }
        "--min-binding-version" => {
            let v: u8 = value.parse().map_err(|_| format!("{flag} must be 1, 2, 3 or 4"))?;
            if !(1..=4).contains(&v) {
                return Err(format!("{flag} must be 1, 2, 3 or 4"));
            }
            policy.min_binding_version = Some(policy.min_binding_version.map_or(v, |old| old.max(v)));
        }
        _ => unreachable!("only called for the crypto-policy flags"),
    }
    Ok(())
}

/// The environment variables that set the crypto policy, and the flag each
/// one reads like.
const CRYPTO_POLICY_ENV: [(&str, &str); 3] = [
    ("OCTET_VERIFY_DENY_ALG", "--deny-alg"),
    ("OCTET_VERIFY_ACCEPT_ALG", "--accept-alg"),
    ("OCTET_VERIFY_MIN_BINDING_VERSION", "--min-binding-version"),
];

/// The crypto policy from the environment, before any flag: each variable in
/// [`CRYPTO_POLICY_ENV`] is read like its flag. Unset or empty means not set;
/// an invalid value (or one that is not UTF-8) is an error, never ignored.
/// Flags then add to it: a deny from either is a deny, the accept lists are
/// merged, and the highest minimum wins.
fn crypto_policy_from_env() -> Result<octet_verify::sigalg::CryptoPolicy, String> {
    let mut policy = octet_verify::sigalg::CryptoPolicy::default();
    for (var, flag) in CRYPTO_POLICY_ENV {
        let value = match std::env::var(var) {
            Ok(v) => v,
            Err(std::env::VarError::NotPresent) => continue,
            Err(std::env::VarError::NotUnicode(_)) => return Err(format!("{var} is not valid UTF-8")),
        };
        if value.trim().is_empty() {
            continue;
        }
        apply_crypto_flag(&mut policy, flag, &value).map_err(|e| e.replacen(flag, var, 1))?;
    }
    Ok(policy)
}

/// Run the `caller-metadata` check, or `None` when the proof carries no
/// callerMetadata stage and no caller-metadata flag was given (a report for an
/// ordinary proof is unchanged). An unreadable `--content` file is not an error
/// here: it makes the entry unresolved (INCONCLUSIVE).
fn caller_metadata_check(
    proof: &LocationProof,
    args: &Args,
) -> anyhow::Result<Option<octet_verify::caller_metadata::CallerMetadataResult>> {
    use octet_verify::caller_metadata::{self as cm, CallerMetadataInputs, Content, RequireContent};
    let has_stage = proof.stage_attestations.iter().any(|s| s.stage == cm::CALLER_METADATA_STAGE);
    let asked = args.caller_manifest.is_some()
        || !args.content.is_empty()
        || !args.require_content.is_empty()
        || args.require_content_all
        || args.require_caller_metadata;
    if !has_stage && !asked {
        return Ok(None);
    }
    let manifest = match &args.caller_manifest {
        None => None,
        Some(path) => {
            let bytes = std::fs::read(path).map_err(|e| anyhow::anyhow!("failed to read --caller-manifest {path}: {e}"))?;
            #[cfg(feature = "caller-metadata")]
            let parsed = cm::CallerManifest::from_json(&bytes);
            // parse_args refuses --caller-manifest on a build without the feature.
            #[cfg(not(feature = "caller-metadata"))]
            let parsed = {
                let _ = bytes;
                Err("this binary was built without the `caller-metadata` feature".to_string())
            };
            Some(parsed)
        }
    };
    let require_content = if args.require_content_all {
        RequireContent::All
    } else if args.require_content.is_empty() {
        RequireContent::None
    } else {
        RequireContent::Keys(args.require_content.clone())
    };
    let inputs = CallerMetadataInputs {
        manifest,
        content: args.content.iter().map(|(k, f)| (k.clone(), Content::File(PathBuf::from(f)))).collect(),
        require_content,
        require_stage: args.require_caller_metadata,
    };
    Ok(Some(cm::check_caller_metadata(proof, &inputs)))
}

/// Parse an `--expect-query-region` spec into a `ProofRegion`, whose canonical
/// reference is then taken with [`query_region_ref`]. Mirrors how Magistrate/the
/// engine build a required region: a disc is `ellipse(lat, lon, r, r, +0.0)`,
/// `earth` uses the default 10000 m altitude, codes are uppercased.
fn parse_query_region_spec(spec: &str) -> Result<octet_verify::navigate::ProofRegion, String> {
    use octet_verify::navigate::{
        proof_region::Region, CountryRegion, EarthRegion, EllipseRegion, LatLon, ProofRegion,
        SubdivisionRegion,
    };
    let floats = |csv: &str, n: usize| -> Result<Vec<f64>, String> {
        let v: Vec<f64> = csv
            .split(',')
            .map(|x| x.trim().parse::<f64>().map_err(|_| format!("{x:?} is not a number")))
            .collect::<Result<_, _>>()?;
        if v.len() != n {
            return Err(format!("expected {n} comma-separated numbers, got {}", v.len()));
        }
        Ok(v)
    };
    let region = match spec.split_once(':') {
        None if spec.eq_ignore_ascii_case("earth") => {
            Region::Earth(EarthRegion { max_altitude_meters: 10000.0 })
        }
        None => return Err(format!("unknown spec {spec:?} (expected earth / country:… / subdivision:… / disc:… / ellipse:… / cellset:…)")),
        Some(("country", v)) => Region::Country(CountryRegion { iso_code: v.trim().to_uppercase() }),
        Some(("subdivision", v)) => Region::Subdivision(SubdivisionRegion { iso_code: v.trim().to_uppercase() }),
        Some(("disc", v)) => {
            let f = floats(v, 3)?;
            Region::Ellipse(EllipseRegion {
                center: Some(LatLon { latitude: f[0], longitude: f[1] }),
                semi_major_m: f[2], semi_minor_m: f[2], heading_deg: 0.0,
            })
        }
        Some(("ellipse", v)) => {
            let f = floats(v, 5)?;
            Region::Ellipse(EllipseRegion {
                center: Some(LatLon { latitude: f[0], longitude: f[1] }),
                semi_major_m: f[2], semi_minor_m: f[3], heading_deg: f[4],
            })
        }
        Some(("cellset", v)) => {
            let text = match v.strip_prefix('@') {
                Some(path) => std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?,
                None => v.to_string(),
            };
            let cell_ids = text
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|t| !t.is_empty())
                .map(|t| {
                    // An S2 token (trailing zeros stripped) or a 16-digit hex id.
                    let t = t.trim().to_ascii_lowercase();
                    if t.len() > 16 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(format!("{t:?} is not an S2 cell token or hex id"));
                    }
                    u64::from_str_radix(&format!("{t:0<16}"), 16).map_err(|e| e.to_string())
                })
                .collect::<Result<Vec<u64>, String>>()?;
            // Never normalised: the digest of a different encoding is a different region.
            octet_verify::s2::check_canonical(&cell_ids).map_err(|e| format!("cellset is not canonical: {e}"))?;
            Region::CellSet(octet_verify::navigate::S2CellSet { cell_ids })
        }
        Some((kind, _)) => return Err(format!("unknown region kind {kind:?}")),
    };
    Ok(ProofRegion { region: Some(region) })
}

/// Compare the proof's bound `query_region` to the reference for the named region.
fn query_region_match_check(spec: &str, report: &Report) -> verify_mod::Check {
    use octet_verify::verify::query_region_ref;
    const NAME: &str = "query-region-match";
    let want = match parse_query_region_spec(spec) {
        Ok(region) => query_region_ref(&region),
        Err(e) => return verify_mod::Check { name: NAME, status: Status::Fail, detail: format!("--expect-query-region: {e}") },
    };
    match (want, report.query_region()) {
        (None, _) => verify_mod::Check { name: NAME, status: Status::Fail,
            detail: "--expect-query-region: that region has no bound reference (a city is unbound)".into() },
        (Some(w), Some(got)) if &w == got => verify_mod::Check { name: NAME, status: Status::Pass,
            detail: "proof's bound query region matches the expected region; its signed verdict answers within(that region)".into() },
        (Some(_), Some(_)) => verify_mod::Check { name: NAME, status: Status::Fail,
            detail: "proof is bound to a DIFFERENT queried region than expected".into() },
        (Some(_), None) => verify_mod::Check { name: NAME, status: Status::Fail,
            detail: "proof carries no bound query region (v2/v1, a background proof, or a city query)".into() },
    }
}

/// Compare the proof's committed licence (semantic-binding v4) to `want`, byte
/// for byte. Neither side is normalised: a non-canonical `want` is refused rather
/// than rewritten, and a proof that commits to no licence fails.
fn license_match_check(want: &str, report: &Report) -> verify_mod::Check {
    use octet_verify::verify::license_id_canonical;
    const NAME: &str = "license-match";
    if !license_id_canonical(want) {
        return verify_mod::Check { name: NAME, status: Status::Fail,
            detail: format!("--expect-license: {:?} is not a canonical lowercase hyphenated UUID", sanitize_terminal(want)) };
    }
    match report.committed_license() {
        Some(got) if got == want => verify_mod::Check { name: NAME, status: Status::Pass,
            detail: "proof commits to the expected licence".into() },
        Some(_) => verify_mod::Check { name: NAME, status: Status::Fail,
            detail: "proof commits to a DIFFERENT licence than expected".into() },
        None => verify_mod::Check { name: NAME, status: Status::Fail,
            detail: "proof commits to no licence (bound under v1-v3, or the semantic binding did not pass)".into() },
    }
}

/// The assertion policy for the CLI flags: legacy unbound assertions only
/// under --allow-unbound-app-attest, and never with --require-attestation.
#[cfg(feature = "appattest")]
fn assertion_policy(require_attestation: bool, allow_unbound: bool) -> octet_verify::appattest_layer::AssertionPolicy {
    use octet_verify::appattest_layer::AssertionPolicy;
    if allow_unbound && !require_attestation { AssertionPolicy::AllowUnbound } else { AssertionPolicy::RequireBound }
}

/// Load the shared App Attest config and verify the proof's evidence against it.
/// Returns the `app-attest` check, followed on a PASS by the
/// `app-attest-validity` NOT-CHECKED line, as the library's `verify_attested` does.
#[cfg(feature = "appattest")]
fn appattest_from_config(
    proof: &octet_verify::navigate::LocationProof,
    cfg_path: &str,
    enrolment_bundle: Option<&str>,
    signing_key_sec1: Option<&[u8]>,
    policy: octet_verify::appattest_layer::AssertionPolicy,
    window: Option<(Option<i64>, i64)>,
) -> anyhow::Result<Vec<verify_mod::Check>> {
    use octet_attest_verify::config::Config;
    use octet_verify::appattest_layer::{
        appattest_check, appattest_validity_check, appattest_validity_not_checked, AppAttestWindow,
        Expectation,
    };

    let cfg = Config::from_file(cfg_path)
        .map_err(|e| anyhow::anyhow!("app-attest config: {e}"))?;
    let aa = cfg
        .app_attest
        .ok_or_else(|| anyhow::anyhow!("app-attest config has no [app_attest] section"))?;
    let expect = Expectation::new(&aa.team_id, &aa.bundle_id, aa.environment.into());
    // Cached key: without --app-attest-enrolment-bundle this is a stateless
    // single-proof check (`None`), so an assertion-only proof reports NOT-CHECKED
    // (it needs the attestation object or a cached key). With a bundle we
    // recover the attested key out of band, so the assertion-only steady state
    // reaches PASS via the cached-key path.
    //: the live assertion must be bound to the SE signing key
    // (certificate_chain[0]); --allow-unbound-app-attest accepts a legacy one as WARN.
    let enrolled = match enrolment_bundle {
        Some(path) => Some(resolve_enrolment_key(path, &expect)?),
        None => None,
    };
    let cached = enrolled.as_ref().map(|(key, _)| key);
    let (check, _key) = appattest_check(proof, &expect, cached, signing_key_sec1, policy);
    let passed = check.status == Status::Pass;
    let mut checks = vec![check];
    if passed {
        // The object the verified key came from: the proof's own (first proof of
        // a key), else the enrolment bundle's.
        let object = proof
            .device_attestation
            .as_ref()
            .and_then(|da| da.app_attest_attestation.as_deref())
            .filter(|o| !o.is_empty())
            .or_else(|| enrolled.as_ref().map(|(_, obj)| obj.as_slice()));
        checks.push(match (window, object) {
            (Some((lower_ms, upper_ms)), Some(obj)) => {
                appattest_validity_check(obj, &AppAttestWindow { lower_ms, upper_ms })
            }
            _ => appattest_validity_not_checked(),
        });
    }
    Ok(checks)
}

/// Recover the attested key from an out-of-band App Attest **enrolment bundle**
/// so an assertion-only proof can be verified via the cached-key path. The
/// bundle is the object-bearing `{key_id, app_attest_attestation,
/// app_attest_assertion, attestation_nonce}` subset the SDK exports; it is
/// deserialized (JSON `v:1` or proto `DeviceAttestation`, sniffed by the leading
/// non-whitespace byte), its attestation object verified to the Apple root against
/// the expected app identity, and its recovered key returned.
///
/// The cached counter is seeded to **0**: a stateless CLI verifies one proof and
/// holds no store, so it does not — and cannot — enforce cross-proof assertion
/// counter monotonicity; that stays the stateful library consumer's job
/// (`verify_attested_cached` + a persisted key). The assertion is still fully
/// bound cryptographically — signature, app identity, and, in the bound form,
/// the Secure-Enclave signing key.
#[cfg(feature = "appattest")]
fn resolve_enrolment_key(
    bundle_path: &str,
    expect: &octet_verify::appattest_layer::Expectation,
) -> anyhow::Result<(octet_attest_verify::appattest::AttestedKey, Vec<u8>)> {
    use octet_verify::appattest_layer::{appattest_enroll, bundle_from_json, bundle_from_proto};

    let bytes = std::fs::read(bundle_path)
        .map_err(|e| anyhow::anyhow!("reading enrolment bundle {bundle_path}: {e}"))?;
    // Sniff the format: a JSON bundle starts with '{' after optional whitespace;
    // anything else is treated as proto DeviceAttestation wire bytes.
    let is_json = bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{');
    let da = if is_json {
        bundle_from_json(&bytes)?
    } else {
        bundle_from_proto(&bytes)?
    };
    let mut key = appattest_enroll(&da, expect)?;
    key.last_counter = 0;
    Ok((key, da.app_attest_attestation.unwrap_or_default()))
}

/// Build and run the online Play Integrity check from the resolved config
/// fields, shared by the local and backend-fetch paths.
///
/// `None` when no `--integrity-*` config is given at all (the check is simply not
/// present). When some but not all of url/token/package are given, returns a
/// NOT-CHECKED so a partial config is loud rather than a silent no-op. A token
/// tied to the proof's signing key may be up to `integrity_max_age_s` old
/// (default `TIED_TOKEN_MAX_AGE_S`); a token with no tie gets the proof's own
/// `max_age_s`, or `integrity_max_age_s` if that is lower. `committed_license`
/// is the report's: on a semantic-binding v4 proof the token must be tied.
#[cfg(feature = "playintegrity")]
#[allow(clippy::too_many_arguments)] // one call per CLI mode, each argument a separate flag or input
fn play_integrity_from_cfg(
    proof: &octet_verify::navigate::LocationProof,
    committed_license: Option<&str>,
    url: Option<&str>,
    token: Option<&str>,
    package: Option<&str>,
    integrity_max_age_s: Option<i64>,
    default_max_age_s: i64,
    now_ms: i64,
) -> Option<verify_mod::Check> {
    use octet_verify::integrity::{play_integrity_check, IntegrityConfig, TIED_TOKEN_MAX_AGE_S};
    match (url, token, package) {
        (None, None, None) => None,
        (Some(decode_url), Some(service_token), Some(pkg)) => {
            let tied_s = integrity_max_age_s.unwrap_or(TIED_TOKEN_MAX_AGE_S);
            let untied_s = default_max_age_s.min(tied_s);
            Some(play_integrity_check(
                proof,
                committed_license,
                &IntegrityConfig {
                    decode_url,
                    service_token,
                    package: pkg,
                    tied_max_age_ms: tied_s.saturating_mul(1000),
                    untied_max_age_ms: untied_s.saturating_mul(1000),
                },
                now_ms,
            ))
        }
        _ => Some(verify_mod::Check {
            name: "play-integrity",
            status: Status::NotChecked,
            detail: "incomplete --integrity-* config (need --integrity-decode-url, \
                     --integrity-decode-token, and --integrity-package)"
                .into(),
        }),
    }
}

/// Detect (and record) reuse of a nullifier across runs using a simple
/// newline-delimited hex file. Appends on first sighting.
///
/// **Best-effort, single-process only.** The read-check-append is not atomic and
/// holds no lock, so two concurrent invocations against the same store can both
/// miss a duplicate (TOCTOU) — this is a local/offline auditing convenience, not
/// a concurrency-safe or authoritative replay defense. Authoritative cross-proof
/// uniqueness is enforced server-side at ingest, where the cross-proof state
/// actually lives.
fn replay_check(store_path: &str, nullifier: &[u8]) -> anyhow::Result<verify_mod::Check> {
    use std::io::Write;
    let hex = to_hex(nullifier);
    let existing = std::fs::read_to_string(store_path).unwrap_or_default();
    let seen = existing.lines().any(|l| l.trim() == hex);
    if seen {
        return Ok(verify_mod::Check {
            name: "replay",
            status: Status::Fail,
            detail: format!("nullifier already present in {store_path}"),
        });
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(store_path)
        .map_err(|e| anyhow::anyhow!("opening nullifier store {store_path}: {e}"))?;
    writeln!(f, "{hex}").map_err(|e| anyhow::anyhow!("writing nullifier store: {e}"))?;
    Ok(verify_mod::Check {
        name: "replay",
        status: Status::Pass,
        detail: "nullifier not seen before; recorded".into(),
    })
}

/// Resolve the hardware P-256 key a proof's stage chain is verified against:
/// an explicit `--hardware-pubkey` file wins, otherwise the key is pulled from
/// the proof's own certificate chain. Returns the key (if any) and a
/// human-readable provenance string for the report. Shared by the local-file
/// path and the backend fetch path so both resolve keys identically.
fn resolve_hardware_key(
    proof: &LocationProof,
    flag: Option<&str>,
) -> anyhow::Result<(Option<P256VerifyingKey>, String)> {
    match flag {
        Some(p) => {
            let key = keys::load_hardware_pubkey(&PathBuf::from(p))?;
            // (rec): a supplied --hardware-pubkey must AGREE with the key
            // in the proof's own certificate_chain[0] when one is extractable.
            // The attested leaf is the signing key by design (it is what the
            // chain attests and what stage-signatures verify against); allowing an
            // operator to override it with a different key is the bug class the
            // attested-leaf binding only catches after the fact. Refuse the
            // conflict up front — verify against the attested key by omitting the
            // flag.
            if let Some(da) = proof.device_attestation.as_ref() {
                if !da.certificate_chain.is_empty() {
                    if let Ok(chain_key) = keys::hardware_pubkey_from_cert_chain(&da.certificate_chain) {
                        if chain_key != key {
                            anyhow::bail!(
                                "--hardware-pubkey conflicts with certificate_chain[0]: the proof \
                                 carries an attested key and verifying against a different key is \
                                 refused (omit --hardware-pubkey to use the attested key)"
                            );
                        }
                    }
                }
            }
            Ok((Some(key), "--hardware-pubkey".into()))
        }
        None => match proof.device_attestation.as_ref() {
            Some(da) if !da.certificate_chain.is_empty() => {
                match keys::hardware_pubkey_from_cert_chain(&da.certificate_chain) {
                    Ok(vk) => Ok((Some(vk), "certificate_chain".into())),
                    Err(e) => Ok((None, format!("certificate_chain present but unreadable: {e}"))),
                }
            }
            _ => Ok((None, "none (no certificate_chain; supply --hardware-pubkey)".into())),
        },
    }
}

fn read_input(path: Option<&str>) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    match path {
        Some(p) => std::fs::read(p).map_err(|e| anyhow::anyhow!("reading {p}: {e}")),
        None => {
            let mut buf = Vec::new();
            std::io::stdin()
                .read_to_end(&mut buf)
                .map_err(|e| anyhow::anyhow!("reading stdin: {e}"))?;
            if buf.is_empty() {
                anyhow::bail!("no input — pass a file path or pipe bytes on stdin");
            }
            Ok(buf)
        }
    }
}

// --- reporting ---

/// Headline reflects assurance precisely: a passing structure with unverified
/// signatures, or with caller content left unresolved, is INCONCLUSIVE, never
/// VALID.
fn headline(report: &Report) -> &'static str {
    if !report.is_valid() {
        return "INVALID";
    }
    if !report.sigs_verified() {
        "INCONCLUSIVE (signatures not verified)"
    } else if !report.content_resolved() {
        "INCONCLUSIVE (content unresolved)"
    } else {
        "VALID"
    }
}

/// JSON value for the signed spoofing verdict: the quoted proto name, or `null`
/// when it is not semantically bound or is UNSPECIFIED.
fn spoofing_verdict_json(report: &Report) -> String {
    match report.spoofing_verdict() {
        Some(v) => format!("\"{}\"", verify_mod::spoofing_verdict_name(v)),
        None => "null".into(),
    }
}

/// JSON value for the signed inside/outside verdict: a quoted string, or
/// `null` when there is no signed verdict. INDETERMINATE stays distinct.
fn location_verdict_json(report: &Report) -> &'static str {
    use octet_verify::verify::SignedLocationVerdict::*;
    match report.location_verdict() {
        Some(Inside) => "\"inside\"",
        Some(Outside) => "\"outside\"",
        Some(Indeterminate) => "\"indeterminate\"",
        None => "null",
    }
}

/// JSON value for the bound queried region: `{"region_type":N,"region_id":"<hex>"}`
/// or `null` when the proof carries no bound query (v2/v1, background, or city).
fn query_region_json(report: &Report) -> String {
    match report.query_region() {
        Some(q) => format!(
            "{{\"region_type\": {}, \"region_id\": \"{}\"}}",
            q.region_type,
            q.region_id.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ),
        None => "null".into(),
    }
}

/// JSON value for the proof's readable caller manifest (field 19): an array of
/// `{"key","content_type","size","sha256","locator"}` (sha256 hex, locator `""`
/// when none), or `null` when the proof carries none or it did not recompute the
/// signed stage.
fn caller_manifest_json(report: &Report) -> String {
    let Some(m) = report.caller_manifest() else { return "null".into() };
    let entries: Vec<String> = m
        .entries
        .iter()
        .map(|e| {
            format!(
                "{{\"key\": \"{}\", \"content_type\": \"{}\", \"size\": {}, \"sha256\": \"{}\", \"locator\": \"{}\"}}",
                json_escape(&e.key),
                json_escape(&e.content_type),
                e.size,
                e.sha256.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                json_escape(&e.locator)
            )
        })
        .collect();
    format!("[{}]", entries.join(", "))
}

/// Tri-state CLI exit code — the single source of truth for every command:
///   `0` = authentic (VALID) · `1` = invalid (a check failed) ·
///   `3` = inconclusive (structure ok, signatures not verified, or caller
///   content unresolved).
/// `2` is reserved for usage / IO / decode / backend errors (returned
/// elsewhere). INCONCLUSIVE is deliberately non-zero so that
/// `octet-verify … && deploy` can never treat an unverified proof as success.
fn exit_code(report: &Report) -> ExitCode {
    if !report.is_valid() {
        ExitCode::from(1)
    } else if report.is_authentic() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn print_human(report: &Report) {
    println!("== octet-verify ==");
    println!("verdict: {}", headline(report));
    println!();
    for c in &report.checks {
        println!("  [{:>11}] {:<22} {}", c.status.tag(), c.name, sanitize_terminal(&c.detail));
    }
    println!();
    println!(
        "{} pass · {} fail · {} warn · {} not-checked",
        report.count(Status::Pass),
        report.count(Status::Fail),
        report.count(Status::Warn),
        report.count(Status::NotChecked),
    );
}

fn print_json(report: &Report) {
    use octet_verify::claim_privacy::ClaimPrivacy;
    let mut out = String::from("{\n");
    // `valid` reflects AUTHENTICITY (not rejected AND signatures verified), so a
    // consumer keying on it can't be fooled by a structurally-fine but
    // signature-unverified proof. `verdict` carries the full tri-state string
    // (VALID / INCONCLUSIVE / INVALID) and `signatures_verified` exposes the
    // crypto bit directly, so a careful consumer can still tell the states apart.
    out.push_str(&format!("  \"verdict\": \"{}\",\n", headline(report)));
    out.push_str(&format!("  \"valid\": {},\n", report.is_authentic()));
    out.push_str(&format!("  \"signatures_verified\": {},\n", report.sigs_verified()));
    // Typed signals so automation needn't string-match `checks`: `attested` is
    // the hardware-attestation bit, `region_asserted` is true only when an
    // operator region expectation was supplied and held, and
    // `semantically_bound` is the tamper-evidence bit for the human-meaningful
    // fields — false for a v1 city/earth region, whose geometry the v1
    // preimage does not cover, so a consumer reading those fails closed.
    out.push_str(&format!("  \"attested\": {},\n", report.is_attested()));
    out.push_str(&format!("  \"region_asserted\": {},\n", report.region_asserted()));
    out.push_str(&format!("  \"semantically_bound\": {},\n", report.is_semantically_bound()));
    // The device's SIGNED inside/outside verdict, or null when there is no
    // signed verdict (v1 / unbound / UNSPECIFIED). INDETERMINATE is preserved.
    out.push_str(&format!("  \"location_verdict\": {},\n", location_verdict_json(report)));
    // The SIGNED spoofing-verdict tier, or null when semantic binding did not
    // pass (an unbound verdict is not trustworthy) or the verdict is UNSPECIFIED.
    out.push_str(&format!("  \"spoofing_verdict\": {},\n", spoofing_verdict_json(report)));
    // The bound queried region the verdict answers about (, v3), or null. A
    // consumer matches `region_id` against its own query_region_ref(R) to read
    // within(R) directly. region_id is hex.
    out.push_str(&format!("  \"query_region\": {},\n", query_region_json(report)));
    // The licence the proof commits to (semantic-binding v4), or null. Set only
    // when v4 verified; compare it byte for byte with the licence you decide under.
    out.push_str(&format!("  \"committed_license\": {},\n", match report.committed_license() {
        Some(l) => format!("\"{}\"", json_escape(l)),
        None => "null".into(),
    }));
    // The proof's readable caller manifest (field 19), or null when it carries
    // none or it did not recompute the signed stage. sha256 is hex; locator is an
    // unauthenticated hint.
    out.push_str(&format!("  \"caller_manifest\": {},\n", caller_manifest_json(report)));
    // Whether the claimed region discloses the device position: "snapped" (built
    // on the grid), "legacy" (centred on the device) or "not_applicable", with the
    // grid level of a snapped disc, else null.
    let (privacy, grid_level) = match report.claim_privacy() {
        Some(ClaimPrivacy::Snapped { grid_level }) => ("\"snapped\"", grid_level),
        Some(ClaimPrivacy::Legacy) => ("\"legacy\"", None),
        Some(ClaimPrivacy::NotApplicable) => ("\"not_applicable\"", None),
        None => ("null", None),
    };
    out.push_str(&format!("  \"claim_privacy\": {privacy},\n"));
    out.push_str(&format!("  \"grid_level\": {},\n", grid_level.map_or("null".into(), |l| l.to_string())));
    out.push_str("  \"checks\": [\n");
    for (i, c) in report.checks.iter().enumerate() {
        let comma = if i + 1 < report.checks.len() { "," } else { "" };
        out.push_str(&format!(
            "    {{\"name\": \"{}\", \"status\": \"{}\", \"detail\": \"{}\"}}{}\n",
            c.name,
            c.status.tag(),
            json_escape(&c.detail),
            comma
        ));
    }
    out.push_str("  ]\n}");
    println!("{out}");
}

/// Reject a proof that smuggles a duplicate of a non-repeated proto field —
/// prost keeps the last value silently, so an appended second `timestamp_ms`
/// (etc.) makes this verifier and another parser disagree. A `Fail` here makes
/// the proof INVALID. See `octet_verify::wire`.
/// Load Google's key-attestation revocation list (`--android-status`) from a
/// file, or from an `https://` URL on a `net` build. Any failure is an error: a
/// list that cannot be read is never taken for an empty one.
fn load_android_status(src: &str) -> Result<octet_verify::verify::AndroidRevocations, String> {
    #[cfg(feature = "appattest")]
    {
        let text = if src.starts_with("https://") || src.starts_with("http://") {
            #[cfg(feature = "net")]
            {
                octet_verify::url_policy::fetch_text(src).map_err(|e| format!("--android-status: {e}"))?
            }
            #[cfg(not(feature = "net"))]
            {
                return Err("--android-status: fetching a URL needs the `net` feature; pass a file".into());
            }
        } else {
            std::fs::read_to_string(src).map_err(|e| format!("--android-status {src}: {e}"))?
        };
        octet_verify::verify::AndroidRevocations::from_google_json(&text).map_err(|e| format!("--android-status: {e}"))
    }
    #[cfg(not(feature = "appattest"))]
    {
        let _ = src;
        Err("--android-status needs a build with the `appattest` feature".into())
    }
}

/// `root-of-trust` and `revocation`, after the attestation checks. The layer
/// reads them from the key-attestation chain; when it did not run (a build
/// without `appattest`, or `--skip-hardware-attestation`), what was asked for
/// FAILs rather than going unchecked.
fn push_root_of_trust(
    report: &mut Report,
    proof: &LocationProof,
    now_ms: i64,
    window: Option<ValidationWindow>,
    require_verified_boot: bool,
    revocations: Option<&octet_verify::verify::AndroidRevocations>,
    layer_ran: bool,
) {
    #[cfg(feature = "appattest")]
    if layer_ran {
        octet_verify::appattest_layer::push_root_of_trust_checks(
            report,
            proof,
            now_ms,
            window,
            require_verified_boot,
            revocations,
        );
        return;
    }
    let _ = (proof, now_ms, window, layer_ran);
    let why = if cfg!(feature = "appattest") {
        "--skip-hardware-attestation skips the key-attestation chain"
    } else {
        "this binary was built without the `appattest` feature"
    };
    if require_verified_boot {
        report.checks.push(verify_mod::Check {
            name: "root-of-trust",
            status: Status::Fail,
            detail: format!("verified boot is required, but {why}"),
        });
    }
    if revocations.is_some() {
        report.checks.push(verify_mod::Check {
            name: "revocation",
            status: Status::Fail,
            detail: format!("a revocation list was given, but {why}"),
        });
    }
}

fn wire_check(proof_bytes: &[u8]) -> verify_mod::Check {
    let dups = octet_verify::wire::duplicate_singular_fields(proof_bytes);
    if dups.is_empty() {
        verify_mod::Check {
            name: "wire-format",
            status: Status::Pass,
            detail: "no duplicate non-repeated proto fields".into(),
        }
    } else {
        let names: Vec<String> = dups
            .iter()
            .map(|f| format!("{} (field {f})", octet_verify::wire::field_name(*f)))
            .collect();
        verify_mod::Check {
            name: "wire-format",
            status: Status::Fail,
            detail: format!(
                "duplicate non-repeated proto field(s): {} — last-wins smuggling",
                names.join(", ")
            ),
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            // Every other C0 control byte — notably ESC (0x1b), which drives
            // ANSI/OSC terminal sequences — becomes \uXXXX, so the output is
            // valid JSON (jq / json.loads safe) and carries no control bytes.
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Render an attacker-influenced string safe to print to a terminal. C0 control
/// bytes (including ESC, which drives ANSI/OSC escape sequences) and DEL are
/// rendered as visible `\xHH` escapes, so a crafted stage name, region label, or
/// backend-supplied id cannot inject terminal control sequences through the
/// verifier's own human-readable output.
fn sanitize_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if (c as u32) < 0x20 || c == '\u{7f}' {
            out.push_str(&format!("\\x{:02x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// --- argument parsing ---

fn parse_args() -> Result<Args, String> {
    let mut args = Args { crypto_policy: crypto_policy_from_env()?, ..Args::default() };
    let mut iter = std::env::args().skip(1);
    while let Some(a) = iter.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{}", include_str!("octet-verify-help.txt"));
                std::process::exit(0);
            }
            "--envelope" => args.envelope = true,
            "--json" => args.json = true,
            "--hardware-pubkey" => args.hardware_pubkey = Some(need_value(&mut iter, &a)?),
            "--ed25519-pubkey" => args.ed25519_pubkey = Some(need_value(&mut iter, &a)?),
            "--nullifier-store" => args.nullifier_store = Some(need_value(&mut iter, &a)?),
            "--expect-region" => args.expect_region = Some(need_value(&mut iter, &a)?),
            "--expect-query-region" => args.expect_query_region = Some(need_value(&mut iter, &a)?),
            "--expect-license" => args.expect_license = Some(need_value(&mut iter, &a)?),
            "--expect-region-type" => {
                let v = need_value(&mut iter, &a)?;
                if !octet_verify::verify::is_known_region_type(&v) {
                    return Err(format!(
                        "--expect-region-type: unknown region type {v:?} (expected one of {:?})",
                        octet_verify::verify::REGION_TYPES
                    ));
                }
                args.expect_region_type = Some(v);
            }
            "--expect-region-contains" => {
                let v = need_value(&mut iter, &a)?;
                args.expect_region_contains = Some(parse_latlon(&v)?);
            }
            "--session-nonce" => {
                let v = need_value(&mut iter, &a)?;
                args.session_nonce = Some(parse_hex_nonce(&v)?);
            }
            "--require-session-binding" => args.require_session_binding = true,
            "--caller-manifest" => args.caller_manifest = Some(need_value(&mut iter, &a)?),
            "--content" => {
                let v = need_value(&mut iter, &a)?;
                match v.split_once('=') {
                    Some((k, f)) if !k.is_empty() && !f.is_empty() => args.content.push((k.to_owned(), f.to_owned())),
                    _ => return Err(format!("--content {v:?}: expected <key>=<file>")),
                }
            }
            "--require-content" => args.require_content.push(need_value(&mut iter, &a)?),
            "--require-content-all" => args.require_content_all = true,
            "--require-caller-metadata" => args.require_caller_metadata = true,
            "--require-schema-v2" => args.require_schema_v2 = true,
            "--require-attestation" => args.require_attestation = true,
            "--allow-unbound-app-attest" => args.allow_unbound_app_attest = true,
            "--require-private-claims" => args.require_private_claims = true,
            "--require-verified-boot" => args.require_verified_boot = true,
            "--android-status" => {
                let v = need_value(&mut iter, &a)?;
                args.android_revocations = Some(load_android_status(&v)?);
            }
            "--accept-alg" | "--deny-alg" | "--min-binding-version" => {
                let v = need_value(&mut iter, &a)?;
                apply_crypto_flag(&mut args.crypto_policy, &a, &v)?;
            }
            "--require-verdict" => {
                let v = need_value(&mut iter, &a)?;
                args.require_verdict = Some(parse_required_verdict(&v)?);
            }
            "--app-attest-config" => args.app_attest_config = Some(need_value(&mut iter, &a)?),
            "--integrity-decode-url" => args.integrity_decode_url = Some(need_value(&mut iter, &a)?),
            "--integrity-decode-token" => args.integrity_decode_token = Some(need_value(&mut iter, &a)?),
            "--integrity-package" => args.integrity_package = Some(need_value(&mut iter, &a)?),
            "--integrity-max-age-seconds" => {
                let v = need_value(&mut iter, &a)?;
                args.integrity_max_age_s =
                    Some(v.parse().map_err(|e| format!("bad --integrity-max-age-seconds: {e}"))?);
            }
            "--app-attest-enrolment-bundle" => {
                args.app_attest_enrolment_bundle = Some(need_value(&mut iter, &a)?);
            }
            "--app-attest-window" => {
                args.app_attest_window = Some(parse_app_attest_window(&need_value(&mut iter, &a)?)?);
            }
            "--android-app-identity" => {
                let v = need_value(&mut iter, &a)?;
                args.android_app_identities.push(parse_android_identity(&v)?);
            }
            "--skip-hardware-attestation" => args.skip_hardware_attestation = true,
            "--max-age-seconds" => {
                let v = need_value(&mut iter, &a)?;
                args.max_age_s = Some(v.parse().map_err(|e| format!("bad --max-age-seconds: {e}"))?);
            }
            "--at" => args.at_ms = Some(parse_instant_ms(&need_value(&mut iter, &a)?)?),
            "--window" => args.validation_window = Some(parse_window(&need_value(&mut iter, &a)?)?),
            s if s.starts_with("--") => return Err(format!("unknown flag: {s}")),
            _ => {
                if args.path.is_some() {
                    return Err(format!("unexpected extra argument: {a}"));
                }
                args.path = Some(a);
            }
        }
    }
    // The enrolment bundle needs the app identity to verify against; the
    // config is the only source of team/bundle, so require it.
    if args.app_attest_enrolment_bundle.is_some() && args.app_attest_config.is_none() {
        return Err("--app-attest-enrolment-bundle requires --app-attest-config".to_string());
    }
    if args.app_attest_window.is_some() && args.app_attest_config.is_none() {
        return Err("--app-attest-window requires --app-attest-config".to_string());
    }
    if args.at_ms.is_some() && args.validation_window.is_some() {
        return Err("--at and --window are mutually exclusive".to_string());
    }
    if !args.content.is_empty() && args.caller_manifest.is_none() {
        return Err("--content requires --caller-manifest".to_string());
    }
    #[cfg(not(feature = "caller-metadata"))]
    if args.caller_manifest.is_some() {
        return Err("--caller-manifest needs a build with --features caller-metadata".to_string());
    }
    Ok(args)
}

fn need_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    iter.next().ok_or_else(|| format!("{flag} requires a value"))
}

/// The instant the time-dependent checks run at: the window's upper bound, else
/// `--at`, else the wall clock.
fn validation_now_ms(at_ms: Option<i64>, window: Option<ValidationWindow>) -> i64 {
    window.map(|w| w.not_after_ms).or(at_ms).unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    })
}

/// Parse a `--at` / `--window` instant: RFC 3339 (`2026-07-29T12:12:37Z`, optional
/// fractional seconds, `Z` or a `±HH:MM` offset), or an integer number of Unix
/// milliseconds. Returns Unix milliseconds.
fn parse_instant_ms(s: &str) -> Result<i64, String> {
    let s = s.trim();
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse().map_err(|e| format!("bad instant {s:?}: {e}"));
    }
    let bad = || format!("bad instant {s:?}: expected RFC 3339 (2026-07-29T12:12:37Z) or Unix milliseconds");
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't') || b[13] != b':' || b[16] != b':' {
        return Err(bad());
    }
    let num = |r: std::ops::Range<usize>| -> Result<i64, String> {
        let t = s.get(r).ok_or_else(bad)?;
        if t.bytes().all(|c| c.is_ascii_digit()) { t.parse().map_err(|_| bad()) } else { Err(bad()) }
    };
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    // Fractional seconds: keep millisecond precision, ignore further digits.
    let mut i = 19;
    let mut millis = 0i64;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
        if i == start {
            return Err(bad());
        }
        let frac = &s[start..i.min(start + 3)];
        millis = frac.parse::<i64>().map_err(|_| bad())? * 10i64.pow(3 - frac.len() as u32);
    }
    let offset_s = match s.get(i..) {
        Some("Z") | Some("z") => 0,
        Some(o) if o.len() == 6 && matches!(o.as_bytes()[0], b'+' | b'-') && o.as_bytes()[3] == b':' => {
            let sign = if o.as_bytes()[0] == b'-' { -1 } else { 1 };
            sign * (num(i + 1..i + 3)? * 3600 + num(i + 4..i + 6)? * 60)
        }
        _ => return Err(bad()),
    };
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month)
        || hour > 23 || minute > 59 || second > 60
    {
        return Err(bad());
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second.min(59) - offset_s;
    Ok(secs * 1000 + millis)
}

/// `--window <from>/<to>`: two instants separated by `/` (ISO 8601 interval
/// notation), each as accepted by [`parse_instant_ms`].
fn parse_window(s: &str) -> Result<ValidationWindow, String> {
    let (from, to) = s
        .split_once('/')
        .ok_or_else(|| format!("bad --window {s:?}: expected <from>/<to>"))?;
    let (from, to) = (parse_instant_ms(from)?, parse_instant_ms(to)?);
    ValidationWindow::new(from, to).ok_or_else(|| format!("bad --window {s:?}: start is after end"))
}

/// `--app-attest-window <lower|leaf>/<upper>`: like `--window`, except the lower
/// bound may be `leaf` (the leaf certificate's own notBefore), returned as `None`.
fn parse_app_attest_window(s: &str) -> Result<(Option<i64>, i64), String> {
    let (lower, upper) = s
        .split_once('/')
        .ok_or_else(|| format!("bad --app-attest-window {s:?}: expected <lower|leaf>/<upper>"))?;
    let lower = match lower.trim() {
        "leaf" => None,
        l => Some(parse_instant_ms(l)?),
    };
    let upper = parse_instant_ms(upper)?;
    if lower.is_some_and(|l| l > upper) {
        return Err(format!("bad --app-attest-window {s:?}: start is after end"));
    }
    Ok((lower, upper))
}

fn days_in_month(year: i64, month: i64) -> i64 {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Decode a hex string (optional `0x`, even length) into raw bytes — the CLI
/// form of `--session-nonce`. The library API (`VerifyOptions.session_nonce`)
/// takes raw bytes directly, which is what a relying party integrating the crate
/// uses; the flag is a convenience for manual verification and testing.
fn parse_hex_nonce(s: &str) -> Result<Vec<u8>, String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err("--session-nonce must be an even-length hex string".into());
    }
    let nibble = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("--session-nonce is not valid hex".into()),
        }
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i < b.len() {
        out.push((nibble(b[i])? << 4) | nibble(b[i + 1])?);
        i += 2;
    }
    Ok(out)
}

/// Parse `--expect-region-contains "<lat>,<lon>"` into decimal degrees, with
/// range validation so a transposed or out-of-range point fails loud.
fn parse_latlon(s: &str) -> Result<(f64, f64, Option<f64>), String> {
    let (a, rest) = s
        .split_once(',')
        .ok_or_else(|| format!("--expect-region-contains: expected \"<lat>,<lon>[,<h>]\", got {s:?}"))?;
    let (b, h) = match rest.split_once(',') {
        Some((b, h)) => (b, Some(h)),
        None => (rest, None),
    };
    let lat: f64 = a
        .trim()
        .parse()
        .map_err(|_| format!("--expect-region-contains: latitude {:?} is not a number", a.trim()))?;
    let lon: f64 = b
        .trim()
        .parse()
        .map_err(|_| format!("--expect-region-contains: longitude {:?} is not a number", b.trim()))?;
    if !(-90.0..=90.0).contains(&lat) {
        return Err(format!("--expect-region-contains: latitude {lat} out of range [-90, 90]"));
    }
    if !(-180.0..=180.0).contains(&lon) {
        return Err(format!("--expect-region-contains: longitude {lon} out of range [-180, 180]"));
    }
    let h = match h {
        None => None,
        Some(h) => {
            let v: f64 = h
                .trim()
                .parse()
                .map_err(|_| format!("--expect-region-contains: height {:?} is not a number", h.trim()))?;
            if !v.is_finite() {
                return Err(format!("--expect-region-contains: height {v} is not finite"));
            }
            Some(v)
        }
    };
    Ok((lat, lon, h))
}

/// Parse `--require-verdict verified|plausible`.
fn parse_required_verdict(s: &str) -> Result<verify_mod::RequiredVerdict, String> {
    verify_mod::RequiredVerdict::parse(s)
        .ok_or_else(|| format!("--require-verdict: expected \"verified\" or \"plausible\", got {s:?}"))
}

/// Parse `--android-app-identity "<package>,<cert_sha256_hex>"` into the expected
/// Android app identity: the package name and the SHA-256 (64 hex chars) of the
/// signing certificate's DER (an `attestationApplicationId` `signatureDigests`
/// entry).
fn parse_android_identity(s: &str) -> Result<(String, [u8; 32]), String> {
    let (pkg, hex) = s.split_once(',').ok_or_else(|| {
        format!("--android-app-identity: expected \"<package>,<cert_sha256_hex>\", got {s:?}")
    })?;
    let pkg = pkg.trim();
    if pkg.is_empty() {
        return Err("--android-app-identity: empty package name".into());
    }
    let hex = hex.trim();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "--android-app-identity: cert sha256 must be 64 hex chars, got {:?}",
            hex
        ));
    }
    let mut cert = [0u8; 32];
    for (i, byte) in cert.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| "--android-app-identity: cert sha256 is not valid hex".to_string())?;
    }
    Ok((pkg.to_string(), cert))
}

// ===========================================================================
// Backend fetch mode (subcommands: fetch / watch / range)
//
// Trust boundary: the backend is untrusted. These subcommands fetch *bytes*
// and run the exact same local verification pipeline as a local file — no
// backend-supplied field ever contributes to a verdict. See
// VERIFICATION-SPEC.md "Backend fetch mode".
// ===========================================================================

/// Without the `net` feature the backend client is not compiled in: fail loud
/// with a build hint rather than silently doing nothing.
#[cfg(not(feature = "net"))]
fn backend_dispatch(_argv: &[String]) -> ExitCode {
    eprintln!(
        "error: the `fetch`, `watch`, and `range` subcommands require a build with the \
         `net` feature.\n\n    cargo build --features net\n\n\
         The default build is the lean, offline, publicly-auditable verifier and \
         pulls no networking or JSON dependencies."
    );
    ExitCode::from(2)
}

#[cfg(feature = "net")]
fn backend_dispatch(argv: &[String]) -> ExitCode {
    // A dependency panic (an unexpected ureq/url/serde edge) must not abort the
    // process with exit 101 — outside the documented 0/1/2/3 contract. The
    // default panic hook still prints the panic to stderr (fail loud), but we
    // catch the unwind and map it to the usage/IO/backend-error code (2).
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| backend::run(argv))) {
        Ok(Ok(code)) => code,
        Ok(Err(e)) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
        Err(_) => {
            eprintln!("error: backend operation panicked (treated as a backend error, exit 2)");
            ExitCode::from(2)
        }
    }
}

#[cfg(feature = "net")]
mod backend {
    use std::collections::HashMap;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use anyhow::{anyhow, bail, Result};
    use octet_verify::backend::{Backend, Envelope};
    use octet_verify::crypto::{canonical_sig, sha256, SigEncoding};
    use octet_verify::navigate::LocationProof;
    use octet_verify::prost::Message;
    use octet_verify::verify::{verify, Check, Report, Status, ValidationWindow, VerifyOptions};

    use super::{
        headline, json_escape, location_verdict_json, parse_android_identity, parse_hex_nonce,
        parse_latlon, parse_required_verdict, sanitize_terminal, spoofing_verdict_json, to_hex,
        DEFAULT_MAX_AGE_S,
    };

    const DEFAULT_WATCH_INTERVAL_S: u64 = 5;

    enum Sub {
        Fetch { proof_id: String },
        Watch,
        Range,
    }

    // The App Attest and Android identity flags are parsed in every build, but
    // only an `appattest` build uses them.
    #[cfg_attr(not(feature = "appattest"), allow(dead_code))]
    struct Args {
        sub: Sub,
        backend: String,
        token: String,
        seen_store: Option<String>,
        hardware_pubkey: Option<String>,
        expect_region: Option<String>,
        expect_region_type: Option<String>,
        expect_region_contains: Option<(f64, f64, Option<f64>)>,
        session_nonce: Option<Vec<u8>>,
        require_session_binding: bool,
        require_schema_v2: bool,
        require_attestation: bool,
        allow_unbound_app_attest: bool,
        require_verdict: Option<octet_verify::verify::RequiredVerdict>,
        require_private_claims: bool,
        require_verified_boot: bool,
        android_revocations: Option<octet_verify::verify::AndroidRevocations>,
        crypto_policy: octet_verify::sigalg::CryptoPolicy,
        max_age_s: Option<i64>,
        at_ms: Option<i64>,
        validation_window: Option<ValidationWindow>,
        json: bool,
        interval_s: u64,
        since: Option<String>,
        until: Option<String>,
        app_attest_config: Option<String>,
        app_attest_enrolment_bundle: Option<String>,
        app_attest_window: Option<(Option<i64>, i64)>,
        android_app_identities: Vec<(String, [u8; 32])>,
        skip_hardware_attestation: bool,
        integrity_decode_url: Option<String>,
        integrity_decode_token: Option<String>,
        integrity_package: Option<String>,
        integrity_max_age_s: Option<i64>,
    }

    pub fn run(argv: &[String]) -> Result<ExitCode> {
        let args = parse(argv)?;
        let mut backend = Backend::connect(&args.backend, &args.token)?;
        let mut seen = SeenStore::load(args.seen_store.clone())?;

        match args.sub {
            Sub::Fetch { ref proof_id } => {
                let env = backend.fetch_one(proof_id)?;
                let report = verify_envelope(&mut seen, &env, &args)?;
                emit(&env, &report, args.json);
                Ok(verdict_exit(&report))
            }
            Sub::Range => run_range(&mut backend, &mut seen, &args),
            Sub::Watch => run_watch(&mut backend, &mut seen, &args),
        }
    }

    fn run_range(backend: &mut Backend, seen: &mut SeenStore, args: &Args) -> Result<ExitCode> {
        let envs = backend.fetch_range(args.since.as_deref(), args.until.as_deref())?;
        let mut total = 0usize;
        let mut invalid = 0usize;
        let mut inconclusive = 0usize;
        for env in &envs {
            let report = verify_envelope(seen, env, args)?;
            if !report.is_valid() {
                invalid += 1; // a check actively failed (incl. refetch-consistency)
            } else if !report.is_authentic() {
                inconclusive += 1; // structure ok, signatures never verified
            }
            total += 1;
            emit(env, &report, args.json);
        }
        if !args.json {
            let authentic = total - invalid - inconclusive;
            println!(
                "\n{total} proof(s) · {authentic} authentic · {inconclusive} inconclusive · {invalid} invalid"
            );
        }
        // Worst-state aggregate exit: any INVALID → 1, else any INCONCLUSIVE → 3,
        // else 0. INCONCLUSIVE never collapses into success.
        Ok(if invalid > 0 {
            ExitCode::from(1)
        } else if inconclusive > 0 {
            ExitCode::from(3)
        } else {
            ExitCode::SUCCESS
        })
    }

    fn run_watch(backend: &mut Backend, seen: &mut SeenStore, args: &Args) -> Result<ExitCode> {
        // Long-running live audit. Polls /latest, verifies each *new* proof
        // once, and prints it as it arrives. A repeated proof with identical
        // bytes is skipped; a repeated id with *different* bytes is surfaced as
        // a refetch-consistency FAIL. Ctrl-C stops the loop gracefully and the
        // process exits with the most recent proof's tri-state code (0 authentic
        // / 3 inconclusive / 1 invalid).
        let stop = Arc::new(AtomicBool::new(false));
        let stop_handler = stop.clone();
        ctrlc::set_handler(move || stop_handler.store(true, Ordering::SeqCst))
            .map_err(|e| anyhow!("installing Ctrl-C handler: {e}"))?;

        if !args.json {
            eprintln!(
                "watching {} every {}s — Ctrl-C to stop",
                args.backend, args.interval_s
            );
        }

        // No proofs seen yet → success. Updated to the tri-state code of every
        // verified proof; INCONCLUSIVE never collapses into success.
        let mut last_exit = ExitCode::SUCCESS;
        //: make a long run of empty polls observable, so a `watch` that is
        // quietly returning nothing (backend has no proofs, or is mis-pointed) is
        // distinguishable from one that is verifying. A transport error already
        // fails loud via `?`; a 404 on /latest is the legitimate "no proofs yet"
        // and keeps polling — but we surface a periodic heartbeat for it.
        const EMPTY_POLL_HEARTBEAT: u64 = 12;
        let mut empty_polls: u64 = 0;
        while !stop.load(Ordering::SeqCst) {
            match backend.fetch_latest()? {
                Some(env) => {
                    empty_polls = 0;
                    let bytes = env.proof_bytes()?;
                    let hash = canonical_proof_hash(&bytes);
                    // Re-print only when the bytes are new or have changed; an
                    // identical re-fetch of the same id is the steady state.
                    if !matches!(seen.peek(&env.proof_id, &hash), Seen::Same) {
                        let report = verify_envelope(seen, &env, args)?;
                        last_exit = super::exit_code(&report);
                        emit(&env, &report, args.json);
                    }
                }
                None => {
                    empty_polls += 1;
                    if !args.json && empty_polls.is_multiple_of(EMPTY_POLL_HEARTBEAT) {
                        eprintln!(
                            "still watching — {empty_polls} polls, no proofs yet for this license \
                             (backend reachable, /v1/proofs/latest returns none)"
                        );
                    }
                }
            }
            sleep_interruptible(&stop, args.interval_s);
        }

        if !args.json {
            eprintln!("stopped.");
        }
        Ok(last_exit)
    }

    /// Sleep up to `secs`, waking early if the stop flag is set, so Ctrl-C is
    /// responsive even with a long `--interval`.
    fn sleep_interruptible(stop: &AtomicBool, secs: u64) {
        let mut remaining_ms = secs.saturating_mul(1000);
        while remaining_ms > 0 && !stop.load(Ordering::SeqCst) {
            let chunk = remaining_ms.min(200);
            std::thread::sleep(Duration::from_millis(chunk));
            remaining_ms -= chunk;
        }
    }

    /// Decode + verify one fetched envelope, then append the refetch-consistency
    /// check (invariant 4). The backend metadata on `env` is never consulted.
    fn verify_envelope(seen: &mut SeenStore, env: &Envelope, args: &Args) -> Result<Report> {
        let bytes = env.proof_bytes()?;
        let mut report = verify_bytes(&bytes, args)?;
        // Replay-control binding: bind the `replay_control` values the
        // (untrusted) backend echoed to what the proof actually signed. The proof
        // already decoded inside verify_bytes, so this re-decode always succeeds.
        if let Ok(proof) = LocationProof::decode(&*bytes) {
            report.checks.push(octet_verify::replay::check_replay_binding(
                &proof,
                env.replay_control().as_ref(),
                args.require_schema_v2,
            ));
        }
        let hash = canonical_proof_hash(&bytes);
        report.checks.push(consistency_check(seen.record(&env.proof_id, &hash)));
        Ok(report)
    }

    /// Run the standard local pipeline over raw proof bytes. This mirrors the
    /// local-file path's key resolution deliberately — the existing `run()` is
    /// left untouched per the repo's change constraints — but feeds the bytes
    /// the backend returned. No transport/envelope signature applies here: the
    /// uploaded payload is a bare `octet.proof.LocationProof`.
    fn verify_bytes(proof_bytes: &[u8], args: &Args) -> Result<Report> {
        let proof = LocationProof::decode(proof_bytes)
            .map_err(|e| anyhow!("failed to decode LocationProof: {e}"))?;

        let (hw_key, hw_source) =
            super::resolve_hardware_key(&proof, args.hardware_pubkey.as_deref())?;

        let now_ms = super::validation_now_ms(args.at_ms, args.validation_window);

        let opts = VerifyOptions {
            now_ms,
            max_age_s: args.max_age_s.unwrap_or(DEFAULT_MAX_AGE_S),
            hardware_pubkey: hw_key.as_ref(),
            hw_key_source: &hw_source,
            expect_region: args.expect_region.as_deref(),
            expect_region_type: args.expect_region_type.as_deref(),
            expect_region_contains: args.expect_region_contains.map(|(lat, lon, _)| (lat, lon)),
            expect_region_contains_height_m: args.expect_region_contains.and_then(|p| p.2),
            session_nonce: args.session_nonce.as_deref(),
            require_session_binding: args.require_session_binding,
            require_schema_v2: args.require_schema_v2,
            // Cleared for the core call; re-applied once after the attestation
            // checks below.
            require_attestation: false,
            allow_unbound_app_attest: args.allow_unbound_app_attest,
            require_verdict: args.require_verdict,
            validation_window: args.validation_window,
            require_private_claims: args.require_private_claims,
            require_verified_boot: false,
            android_revocations: None,
        };
        let mut report = verify(&proof, &opts);
        // Same wire-format guard as the local path: fetched bytes are untrusted.
        report.checks.push(super::wire_check(proof_bytes));

        // Offline hardware-attestation layer (feature `appattest`), mirroring the
        // local-file path — a backend-fetched Android proof carries the same
        // certificate chain, so attestation-root + field-2 device-sig apply here.
        if !args.skip_hardware_attestation {
            #[cfg(feature = "appattest")]
            if let Some(cfg_path) = &args.app_attest_config {
                report.checks.extend(super::appattest_from_config(
                    &proof,
                    cfg_path,
                    args.app_attest_enrolment_bundle.as_deref(),
                    hw_key.as_ref().map(|vk| vk.to_sec1_bytes()).as_deref(),
                    super::assertion_policy(args.require_attestation, args.allow_unbound_app_attest),
                    args.app_attest_window,
                )?);
            }
            #[cfg(feature = "appattest")]
            {
                let pubkey_sec1 = hw_key.as_ref().map(|vk| vk.to_sec1_bytes());
                //: bind the Android chain to one of the expected app identities
                // when supplied (--android-app-identity), same as the local-file path.
                let expected_apps: Vec<_> = args.android_app_identities.iter().map(|(pkg, cert)| {
                    octet_verify::appattest_layer::ExpectedAppIdentity {
                        package_name: pkg.clone(),
                        signing_cert_sha256: *cert,
                    }
                }).collect();
                report
                    .checks
                    .push(octet_verify::appattest_layer::attestation_root_check_for(
                        &proof,
                        now_ms,
                        args.validation_window,
                        &expected_apps,
                        pubkey_sec1.as_deref(), // always bind the attested leaf to the signing key
                    ));
                octet_verify::appattest_layer::push_device_signature_check(&mut report, &proof, pubkey_sec1.as_deref());
            }
        }
        super::push_root_of_trust(
            &mut report,
            &proof,
            now_ms,
            args.validation_window,
            args.require_verified_boot,
            args.android_revocations.as_ref(),
            !args.skip_hardware_attestation,
        );
        // Online Play Integrity (, feature `playintegrity`), mirroring the
        // local-file path — a fetched Android proof carries the same field-4 token.
        #[cfg(feature = "playintegrity")]
        report.checks.extend(super::play_integrity_from_cfg(
            &proof,
            report.committed_license(),
            args.integrity_decode_url.as_deref(),
            args.integrity_decode_token.as_deref(),
            args.integrity_package.as_deref(),
            args.integrity_max_age_s,
            args.max_age_s.unwrap_or(DEFAULT_MAX_AGE_S),
            now_ms,
        ));
        #[cfg(not(feature = "playintegrity"))]
        if args.integrity_decode_url.is_some()
            || args.integrity_decode_token.is_some()
            || args.integrity_package.is_some()
        {
            report.checks.push(octet_verify::verify::Check {
                name: "play-integrity",
                status: octet_verify::verify::Status::NotChecked,
                detail: "--integrity-* given but this binary was built without the `playintegrity` feature".into(),
            });
        }

        // Fail-closed when attestation is required — after the attestation
        // checks and outside the skip block, on every build; the core call above
        // ran with require_attestation cleared, so this is the single evaluation.
        if args.require_attestation {
            let c = octet_verify::verify::require_attestation_check(&report);
            report.checks.push(c);
        }
        let policy_checks = octet_verify::verify::crypto_policy_checks(&report, &args.crypto_policy);
        report.checks.extend(policy_checks);
        Ok(report)
    }

    fn consistency_check(seen: Seen) -> Check {
        match seen {
            Seen::New => Check {
                name: "refetch-consistency",
                status: Status::Pass,
                detail: "first sighting of this proof_id; byte-hash recorded".into(),
            },
            Seen::Same => Check {
                name: "refetch-consistency",
                status: Status::Pass,
                detail: "bytes identical to a previously-seen fetch of this proof_id".into(),
            },
            Seen::Conflict { prev } => Check {
                name: "refetch-consistency",
                status: Status::Fail,
                detail: format!(
                    "re-fetched bytes differ from a previously-seen fetch of this proof_id \
                     (was sha256 {prev}…); the backend substituted proof bytes — \
                     refetch-consistency invariant violated"
                ),
            },
        }
    }

    // --- seen-store (refetch consistency, invariant 4) ---

    enum Seen {
        New,
        Same,
        Conflict { prev: String },
    }

    /// Maps `proof_id → sha256(proof_bytes)` hex. Always dedups within a single
    /// run; with `--seen-store <file>` it also persists across runs, mirroring
    /// the local path's `--nullifier-store` (newline-delimited "id hash").
    struct SeenStore {
        seen: HashMap<String, String>,
        path: Option<String>,
    }

    impl SeenStore {
        fn load(path: Option<String>) -> Result<Self> {
            let mut seen = HashMap::new();
            if let Some(p) = &path {
                let existing = std::fs::read_to_string(p).unwrap_or_default();
                for line in existing.lines() {
                    let mut it = line.split_whitespace();
                    if let (Some(id), Some(hash)) = (it.next(), it.next()) {
                        seen.insert(id.to_string(), hash.to_string());
                    }
                }
            }
            Ok(SeenStore { seen, path })
        }

        /// Classify without mutating — used by `watch` to decide whether to
        /// re-print an unchanged latest proof.
        fn peek(&self, proof_id: &str, hash: &str) -> Seen {
            match self.seen.get(proof_id) {
                None => Seen::New,
                Some(prev) if prev == hash => Seen::Same,
                Some(prev) => Seen::Conflict { prev: short(prev) },
            }
        }

        /// Classify and record. New ids are appended to the persistent store
        /// (when configured). A conflicting hash is never overwritten — the
        /// first-seen bytes are the reference.
        fn record(&mut self, proof_id: &str, hash: &str) -> Seen {
            match self.seen.get(proof_id) {
                Some(prev) if prev == hash => Seen::Same,
                Some(prev) => Seen::Conflict { prev: short(prev) },
                None => {
                    self.seen.insert(proof_id.to_string(), hash.to_string());
                    if let Some(p) = &self.path {
                        use std::io::Write;
                        if let Ok(mut f) =
                            std::fs::OpenOptions::new().create(true).append(true).open(p)
                        {
                            let _ = writeln!(f, "{proof_id} {hash}");
                        }
                    }
                    Seen::New
                }
            }
        }
    }

    fn short(hash: &str) -> String {
        hash.chars().take(12).collect()
    }

    /// Hash a proof for refetch-consistency / seen-store dedup over a
    /// signature-canonicalized form, so an ECDSA S-malleated twin — byte-distinct
    /// but equally valid — hashes identically and cannot pose as a different
    /// proof. Falls back to the raw bytes if the proof or its platform encoding
    /// doesn't parse (the hash is a dedup aid, never a verification gate; the
    /// verdict is always computed from the original bytes).
    fn canonical_proof_hash(proof_bytes: &[u8]) -> String {
        let canon = (|| -> Option<Vec<u8>> {
            let mut proof = LocationProof::decode(proof_bytes).ok()?;
            let enc = SigEncoding::for_platform(&proof.platform).ok()?;
            for st in &mut proof.stage_attestations {
                st.signature = canonical_sig(&st.signature, enc);
            }
            let mut buf = Vec::new();
            proof.encode(&mut buf).ok()?;
            Some(buf)
        })();
        let bytes = canon.unwrap_or_else(|| proof_bytes.to_vec());
        to_hex(sha256(&bytes).as_slice())
    }

    // --- output ---

    fn verdict_exit(report: &Report) -> ExitCode {
        super::exit_code(report)
    }

    fn emit(env: &Envelope, report: &Report, json: bool) {
        if json {
            println!("{}", report_json_line(env, report));
        } else {
            print_report_human(env, report);
        }
    }

    /// One JSON object per proof, newline-delimited (JSONL) — stream-friendly
    /// for `range`/`watch`. `valid` is authenticity (not rejected AND signatures
    /// verified), `signatures_verified` is the crypto bit, and `verdict` is the
    /// tri-state string — gate automation on `valid`. The typed bits mirror the
    /// local `--json` report (`attested`, `region_asserted`, `semantically_bound`,
    /// `location_verdict`), so automation never string-matches `checks`. Backend
    /// metadata is echoed under `backend_meta_untrusted` and contributes nothing
    /// to the verdict.
    fn report_json_line(env: &Envelope, report: &Report) -> String {
        let mut out = String::from("{");
        out.push_str(&format!("\"proof_id\":\"{}\",", json_escape(&env.proof_id)));
        out.push_str(&format!("\"verdict\":\"{}\",", headline(report)));
        out.push_str(&format!("\"valid\":{},", report.is_authentic()));
        out.push_str(&format!("\"signatures_verified\":{},", report.sigs_verified()));
        out.push_str(&format!("\"attested\":{},", report.is_attested()));
        out.push_str(&format!("\"region_asserted\":{},", report.region_asserted()));
        out.push_str(&format!("\"semantically_bound\":{},", report.is_semantically_bound()));
        out.push_str(&format!("\"location_verdict\":{},", location_verdict_json(report)));
        out.push_str(&format!("\"spoofing_verdict\":{},", spoofing_verdict_json(report)));
        out.push_str("\"checks\":[");
        for (i, c) in report.checks.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"name\":\"{}\",\"status\":\"{}\",\"detail\":\"{}\"}}",
                c.name,
                c.status.tag(),
                json_escape(&c.detail)
            ));
        }
        out.push_str("],");
        out.push_str(&format!(
            "\"backend_meta_untrusted\":{{\"platform\":{},\"created_at\":{}}}",
            opt_json(&env.platform),
            opt_json(&env.created_at)
        ));
        out.push('}');
        out
    }

    fn opt_json(v: &Option<String>) -> String {
        match v {
            Some(s) => format!("\"{}\"", json_escape(s)),
            None => "null".to_string(),
        }
    }

    fn print_report_human(env: &Envelope, report: &Report) {
        // proof_id and the backend metadata are untrusted, attacker-influenced
        // strings — sanitize before they reach the terminal.
        let plat = env.platform.as_deref().unwrap_or("?");
        let created = env.created_at.as_deref().unwrap_or("?");
        let schema = env.proof_schema.as_deref().unwrap_or("?");
        println!("── proof {} ──", sanitize_terminal(&env.proof_id));
        println!(
            "  backend metadata (untrusted): platform={} created_at={} schema={}",
            sanitize_terminal(plat),
            sanitize_terminal(created),
            sanitize_terminal(schema),
        );
        println!("  verdict: {}", headline(report));
        for c in &report.checks {
            println!("    [{:>11}] {:<22} {}", c.status.tag(), c.name, sanitize_terminal(&c.detail));
        }
    }

    // --- argument parsing ---

    fn parse(argv: &[String]) -> Result<Args> {
        let sub_name = argv.first().map(String::as_str).unwrap_or("");
        let mut backend = None;
        let mut token = None;
        let mut seen_store = None;
        let mut hardware_pubkey = None;
        let mut expect_region = None;
        let mut expect_region_type = None;
        let mut expect_region_contains = None;
        let mut session_nonce = None;
        let mut require_session_binding = false;
        let mut require_schema_v2 = false;
        let mut require_attestation = false;
        let mut allow_unbound_app_attest = false;
        let mut require_verdict = None;
        let mut require_private_claims = false;
        let mut require_verified_boot = false;
        let mut android_revocations = None;
        let mut crypto_policy = super::crypto_policy_from_env().map_err(|e| anyhow!("{e}"))?;
        let mut max_age_s = None;
        let mut at_ms = None;
        let mut validation_window = None;
        let mut json = false;
        let mut interval_s = DEFAULT_WATCH_INTERVAL_S;
        let mut since = None;
        let mut until = None;
        let mut app_attest_config = None;
        let mut integrity_decode_url = None;
        let mut integrity_decode_token = None;
        let mut integrity_package = None;
        let mut integrity_max_age_s = None;
        let mut app_attest_enrolment_bundle = None;
        let mut app_attest_window = None;
        let mut android_app_identities = Vec::new();
        let mut skip_hardware_attestation = false;
        let mut proof_id: Option<String> = None;

        let mut it = argv.iter().skip(1);
        while let Some(a) = it.next() {
            match a.as_str() {
                "--backend" => backend = Some(need(&mut it, a)?),
                "--token" => token = Some(need(&mut it, a)?),
                "--seen-store" => seen_store = Some(need(&mut it, a)?),
                "--hardware-pubkey" => hardware_pubkey = Some(need(&mut it, a)?),
                "--expect-region" => expect_region = Some(need(&mut it, a)?),
                "--expect-region-type" => {
                    let v = need(&mut it, a)?;
                    if !octet_verify::verify::is_known_region_type(&v) {
                        anyhow::bail!(
                            "--expect-region-type: unknown region type {v:?} (expected one of {:?})",
                            octet_verify::verify::REGION_TYPES
                        );
                    }
                    expect_region_type = Some(v);
                }
                "--expect-region-contains" => {
                    expect_region_contains = Some(parse_latlon(&need(&mut it, a)?).map_err(|e| anyhow!("{e}"))?);
                }
                "--session-nonce" => {
                    session_nonce = Some(parse_hex_nonce(&need(&mut it, a)?).map_err(|e| anyhow!("{e}"))?);
                }
                "--require-session-binding" => require_session_binding = true,
                "--require-schema-v2" => require_schema_v2 = true,
                "--require-attestation" => require_attestation = true,
                "--allow-unbound-app-attest" => allow_unbound_app_attest = true,
                "--require-private-claims" => require_private_claims = true,
                "--require-verified-boot" => require_verified_boot = true,
                "--android-status" => {
                    android_revocations =
                        Some(super::load_android_status(&need(&mut it, a)?).map_err(|e| anyhow!("{e}"))?);
                }
                "--accept-alg" | "--deny-alg" | "--min-binding-version" => {
                    let v = need(&mut it, a)?;
                    super::apply_crypto_flag(&mut crypto_policy, a, &v).map_err(|e| anyhow!("{e}"))?;
                }
                "--require-verdict" => {
                    require_verdict =
                        Some(parse_required_verdict(&need(&mut it, a)?).map_err(|e| anyhow!("{e}"))?);
                }
                "--json" => json = true,
                "--at" => {
                    at_ms = Some(super::parse_instant_ms(&need(&mut it, a)?).map_err(|e| anyhow!(e))?);
                }
                "--window" => {
                    validation_window =
                        Some(super::parse_window(&need(&mut it, a)?).map_err(|e| anyhow!(e))?);
                }
                "--max-age-seconds" => {
                    max_age_s = Some(need(&mut it, a)?.parse().map_err(|e| {
                        anyhow!("bad --max-age-seconds: {e}")
                    })?);
                }
                "--interval" => {
                    interval_s = need(&mut it, a)?
                        .parse()
                        .map_err(|e| anyhow!("bad --interval: {e}"))?;
                    if interval_s == 0 {
                        bail!("--interval must be at least 1 second");
                    }
                }
                "--since" => since = Some(need(&mut it, a)?),
                "--until" => until = Some(need(&mut it, a)?),
                "--app-attest-config" => app_attest_config = Some(need(&mut it, a)?),
                "--integrity-decode-url" => integrity_decode_url = Some(need(&mut it, a)?),
                "--integrity-decode-token" => integrity_decode_token = Some(need(&mut it, a)?),
                "--integrity-package" => integrity_package = Some(need(&mut it, a)?),
                "--integrity-max-age-seconds" => {
                    integrity_max_age_s = Some(
                        need(&mut it, a)?
                            .parse()
                            .map_err(|e| anyhow!("bad --integrity-max-age-seconds: {e}"))?,
                    );
                }
                "--app-attest-enrolment-bundle" => {
                    app_attest_enrolment_bundle = Some(need(&mut it, a)?)
                }
                "--app-attest-window" => {
                    app_attest_window = Some(
                        super::parse_app_attest_window(&need(&mut it, a)?).map_err(|e| anyhow!(e))?,
                    );
                }
                "--android-app-identity" => {
                    android_app_identities
                        .push(parse_android_identity(&need(&mut it, a)?).map_err(|e| anyhow!("{e}"))?);
                }
                "--skip-hardware-attestation" => skip_hardware_attestation = true,
                s if s.starts_with("--") => bail!("unknown flag: {s}"),
                _ => {
                    if proof_id.is_some() {
                        bail!("unexpected extra argument: {a}");
                    }
                    proof_id = Some(a.clone());
                }
            }
        }

        let backend = backend.ok_or_else(|| anyhow!("--backend <url> is required"))?;
        let token = token.ok_or_else(|| anyhow!("--token <activation_bearer> is required"))?;

        // The enrolment bundle needs the app identity from the config to verify
        // against, so require --app-attest-config alongside it.
        if app_attest_enrolment_bundle.is_some() && app_attest_config.is_none() {
            bail!("--app-attest-enrolment-bundle requires --app-attest-config");
        }
        if app_attest_window.is_some() && app_attest_config.is_none() {
            bail!("--app-attest-window requires --app-attest-config");
        }

        let sub = match sub_name {
            "fetch" => Sub::Fetch {
                proof_id: proof_id
                    .ok_or_else(|| anyhow!("fetch requires a <proof-id> argument"))?,
            },
            "watch" => {
                if proof_id.is_some() {
                    bail!("watch takes no positional argument");
                }
                Sub::Watch
            }
            "range" => {
                if proof_id.is_some() {
                    bail!("range takes no positional argument (use --since / --until)");
                }
                Sub::Range
            }
            other => bail!("unknown subcommand: {other}"),
        };

        if at_ms.is_some() && validation_window.is_some() {
            anyhow::bail!("--at and --window are mutually exclusive");
        }
        Ok(Args {
            sub,
            backend,
            token,
            seen_store,
            hardware_pubkey,
            expect_region,
            expect_region_type,
            expect_region_contains,
            session_nonce,
            require_session_binding,
            require_schema_v2,
            require_attestation,
            allow_unbound_app_attest,
            require_verdict,
            require_private_claims,
            require_verified_boot,
            android_revocations,
            crypto_policy,
            max_age_s,
            at_ms,
            validation_window,
            json,
            interval_s,
            since,
            until,
            app_attest_config,
            app_attest_enrolment_bundle,
            app_attest_window,
            android_app_identities,
            skip_hardware_attestation,
            integrity_decode_url,
            integrity_decode_token,
            integrity_package,
            integrity_max_age_s,
        })
    }

    fn need<'a>(it: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<String> {
        it.next()
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow!("{flag} requires a value"))
    }
}


// ===========================================================================
// Browser verdict profile (subcommand: browser-verdict, feature `browser`)
//
// Verifies the octet browser product's signed verdict token and its session
// chain. A separate profile from the LocationProof verifier above: its own
// inputs, checks and statuses. See VERIFICATION-SPEC.md, "Browser verdict
// profile".
// ===========================================================================

#[cfg(not(feature = "browser"))]
fn browser_dispatch(_argv: &[String]) -> ExitCode {
    eprintln!(
        "error: the `browser-verdict` subcommand requires a build with the `browser` feature.\n\n    \
         cargo build --features browser        (JWKS from a file)\n    \
         cargo build --features browser,net    (JWKS from a URL, the default)"
    );
    ExitCode::from(2)
}

#[cfg(feature = "browser")]
fn browser_dispatch(argv: &[String]) -> ExitCode {
    match browser_cli::run(argv) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}\n\nrun `octet-verify browser-verdict --help` for usage");
            ExitCode::from(2)
        }
    }
}

#[cfg(feature = "browser")]
mod browser_cli {
    use octet_verify::browser::{
        parse_jwks, parse_roots, verify_browser_verdict_with, BrowserReport, BrowserVerdictInputs,
        BrowserVerdictOptions, LocationCheck, SessionRevisions, VerdictStage, CHALLENGE_JWKS_URL, MANIFEST_URL, PINNED_ROOTS_JSON,
        VERDICT_JWKS_ARCHIVE_URL, VERDICT_JWKS_URL,
    };
    use std::process::ExitCode;

    const HELP: &str = "\
octet-verify browser-verdict — verify an octet browser verdict token and its chain

USAGE:
    octet-verify browser-verdict <verdict-token> [options]

Token arguments take the token itself, @<file>, or - for stdin.

OPTIONS:
    --jwks <url|file>          Verdict JWKS. Default: the live JWKS
                               (https://geo.octetproof.com/.well-known/browser-verdict-jwks.json).
    --archive                  Use the verdict key archive instead, for a stored token
                               whose key has rotated; also checks the key's signing
                               window and revocation.
    --challenge <token>        The challenge token kept from POST /v1/challenge:
                               checks the session link (s0, signature, sessionRef,
                               lid, time window).
    --challenge-jwks <url|file>
                               Challenge JWKS. Default: the live challenge JWKS.
    --edge-log <line|@file>    An edge log line {\"octetChain\":{...}}: checks the
                               edge link. The raw line, log prefix included, is
                               fine: paste it straight from the edge's log.
    --roots <file>             octet's pinned offline roots ({\"roots\":[...]}, as in
                               octet-browser keys/octet-root.json). Default: the
                               roots built into this binary (octet-root-a-2026-10
                               and octet-root-b-2026-10). Never taken from the
                               server being checked.
    --manifest <url|file>      The root manifest JWS. Default with pinned roots:
                               https://geo.octetproof.com/.well-known/octet-browser-manifest.json.jws.
                               Checks the verdict (and challenge) key is listed in
                               it, and takes the key's validity window from it.
    --manifest-seq-store <file>
                               Remember the highest manifest seq seen; a lower one
                               is a rollback and FAILS.
    --min-manifest-seq <n>     Refuse a manifest with seq below n.
    --accept-provisional       Accept a v=4 or v=5 provisional or incomplete-final
                               verdict as a pass. By default only a final one passes
                               (exit 3 otherwise): a provisional verdict is judged on
                               layer 1 alone, fine for showing a page, not for a
                               gated action.
    --revision-store <file>    Remember, per sessionRef, the highest v=4 or v=5
                               revision and the final one accepted; a lower revision,
                               or a second final, FAILS. Updated only after a valid
                               token.
    --accept-alg <names>       Accept only these signature algorithms (comma-separated,
                               repeatable), e.g. ed25519,ecdsa-p256-sha256.
    --deny-alg <names>         Refuse these signature algorithms: an
                               algorithm-policy check FAILS when the verdict, the
                               manifest or the session link used one.
                               OCTET_VERIFY_ACCEPT_ALG / OCTET_VERIFY_DENY_ALG
                               set the same for every run; the flags add to them.
    --now <unix-seconds>       Verification time for the expiry reports (default: now).
    --json                     Machine-readable output.

A URL needs a build with the `net` feature; a JWKS file always works offline.

Exit codes: 0 verified (no check failed), 1 a check failed, 2 usage/IO error,
3 a valid v=4 or v=5 provisional or incomplete-final verdict without
--accept-provisional.
";

    fn read_arg(v: &str) -> Result<String, String> {
        if v == "-" {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(|e| format!("stdin: {e}"))?;
            Ok(s.trim().to_string())
        } else if let Some(path) = v.strip_prefix('@') {
            std::fs::read_to_string(path).map(|s| s.trim().to_string()).map_err(|e| format!("{path}: {e}"))
        } else {
            Ok(v.to_string())
        }
    }

    pub(super) fn load_text(src: &str) -> Result<String, String> {
        if src.starts_with("https://") || src.starts_with("http://") {
            fetch(src)
        } else {
            std::fs::read_to_string(src).map_err(|e| format!("{src}: {e}"))
        }
    }

    fn load_jwks(src: &str) -> Result<Vec<octet_verify::browser::Jwk>, String> {
        parse_jwks(&load_text(src)?).map_err(|e| format!("{src}: {e}"))
    }

    /// HTTPS only (or plain HTTP to a LAN-dev IP), no redirects: what is
    /// fetched here is trust material, so it must not be swappable in transit.
    #[cfg(feature = "net")]
    fn fetch(url: &str) -> Result<String, String> {
        octet_verify::url_policy::fetch_text(url)
    }

    #[cfg(not(feature = "net"))]
    fn fetch(url: &str) -> Result<String, String> {
        Err(format!("{url}: fetching a JWKS needs a build with the `net` feature; download it and pass the file"))
    }

    pub fn run(argv: &[String]) -> Result<ExitCode, String> {
        let mut token = None;
        let (mut jwks, mut archive, mut challenge, mut challenge_jwks) = (None, false, None, None);
        let (mut edge, mut now, mut json) = (None, None, false);
        let (mut roots_file, mut manifest_src, mut seq_store, mut min_seq) = (None, None, None, None::<u64>);
        let (mut accept_provisional, mut revision_store) = (false, None);
        let mut crypto = super::crypto_policy_from_env()?;
        let mut it = argv.iter();
        while let Some(a) = it.next() {
            let mut val = || it.next().cloned().ok_or_else(|| format!("{a} needs a value"));
            match a.as_str() {
                "-h" | "--help" => {
                    print!("{HELP}");
                    return Ok(ExitCode::SUCCESS);
                }
                "--jwks" => jwks = Some(val()?),
                "--archive" => archive = true,
                "--challenge" => challenge = Some(read_arg(&val()?)?),
                "--challenge-jwks" => challenge_jwks = Some(val()?),
                "--edge-log" => edge = Some(read_arg(&val()?)?),
                "--accept-alg" | "--deny-alg" => super::apply_crypto_flag(&mut crypto, a, &val()?)?,
                "--now" => now = Some(val()?.parse::<i64>().map_err(|e| format!("bad --now: {e}"))?),
                "--json" => json = true,
                "--roots" => roots_file = Some(val()?),
                "--manifest" => manifest_src = Some(val()?),
                "--manifest-seq-store" => seq_store = Some(val()?),
                "--min-manifest-seq" => min_seq = Some(val()?.parse().map_err(|e| format!("bad --min-manifest-seq: {e}"))?),
                "--accept-provisional" => accept_provisional = true,
                "--revision-store" => revision_store = Some(val()?),
                s if s.starts_with("--") => return Err(format!("unknown flag: {s}")),
                s if token.is_none() => token = Some(read_arg(s)?),
                s => return Err(format!("unexpected argument: {s}")),
            }
        }
        let token = token.ok_or("missing <verdict-token>")?;
        if archive && jwks.is_some() {
            return Err("pass --jwks or --archive, not both".into());
        }
        let vsrc = jwks.unwrap_or_else(|| (if archive { VERDICT_JWKS_ARCHIVE_URL } else { VERDICT_JWKS_URL }).to_string());
        let vkeys = load_jwks(&vsrc)?;
        let ckeys = match &challenge {
            Some(_) => Some(load_jwks(challenge_jwks.as_deref().unwrap_or(CHALLENGE_JWKS_URL))?),
            None => None,
        };
        let roots_json = match &roots_file {
            Some(f) => std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?,
            None => PINNED_ROOTS_JSON.to_string(),
        };
        let roots = parse_roots(&roots_json).map_err(|e| format!("roots: {e}"))?;
        // The manifest: explicit (a failure is an error), else the published one
        // when there is a root to check it with (unreachable ⇒ NOT-CHECKED).
        let manifest = match (&manifest_src, roots.is_empty()) {
            (Some(src), _) => Some(load_text(src)?),
            (None, true) => None,
            (None, false) => match load_text(MANIFEST_URL) {
                Ok(m) => Some(m),
                Err(e) => {
                    eprintln!("note: root manifest unavailable ({e}); root-manifest is NOT-CHECKED");
                    None
                }
            },
        };
        let stored_seq = match &seq_store {
            Some(f) => match std::fs::read_to_string(f) {
                Ok(t) => Some(t.trim().parse::<u64>().map_err(|e| format!("{f}: not a seq: {e}"))?),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("{f}: {e}")),
            },
            None => None,
        };
        let min_manifest_seq = stored_seq.max(min_seq);
        let now = now.unwrap_or_else(|| {
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
        });
        // The session's revisions so far, looked up by the token's sessionRef. The
        // claims are read before the signature is checked only to find the
        // entry; the verification below decides everything else.
        let mut revisions = match &revision_store {
            Some(f) => read_revision_store(f)?,
            None => serde_json::Map::new(),
        };
        let session_ref = unverified_session_ref(&token);
        let prior = session_ref.as_deref().and_then(|s| revisions.get(s)).map(revisions_from_json).transpose()?;
        let mut report = verify_browser_verdict_with(&BrowserVerdictInputs {
            verdict_token: &token,
            verdict_keys: &vkeys,
            challenge_token: challenge.as_deref(),
            challenge_keys: ckeys.as_deref(),
            edge_log: edge.as_deref(),
            now_unix: now,
            manifest: manifest.as_deref(),
            roots: &roots,
            min_manifest_seq,
        }, &BrowserVerdictOptions { prior });
        // Before the stores move forward: a refused algorithm makes the token invalid.
        if let Some(c) = super::browser_algorithm_policy_check(&crypto.algorithms, &report.signature_algorithms()) {
            report.checks.push(c);
        }
        if let (Some(f), Some(next)) = (&revision_store, report.next_revisions(prior)) {
            let signed_ref = report.claims.as_ref().and_then(|c| c.get("sessionRef")).and_then(|v| v.as_str());
            if let Some(sr) = signed_ref {
                revisions.insert(sr.to_owned(), serde_json::json!({ "highest": next.highest, "final": next.final_revision }));
                let text = serde_json::to_string_pretty(&serde_json::Value::Object(revisions)).expect("serialisable");
                std::fs::write(f, format!("{text}\n")).map_err(|e| format!("{f}: {e}"))?;
            }
        }
        if let (Some(f), Some(seq)) = (&seq_store, report.manifest_seq) {
            if stored_seq.is_none_or(|s| seq > s) {
                std::fs::write(f, format!("{seq}\n")).map_err(|e| format!("{f}: {e}"))?;
            }
        }
        if json {
            println!("{}", to_json(&report, accept_provisional));
        } else {
            print_human(&report, accept_provisional);
        }
        Ok(if !report.is_valid() {
            ExitCode::from(1)
        } else if report.passes_gate(accept_provisional) {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        })
    }

    fn read_revision_store(f: &str) -> Result<serde_json::Map<String, serde_json::Value>, String> {
        match std::fs::read_to_string(f) {
            Ok(t) => match serde_json::from_str(&t) {
                Ok(serde_json::Value::Object(m)) => Ok(m),
                _ => Err(format!("{f}: not a revision store (a JSON object keyed by sessionRef)")),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(serde_json::Map::new()),
            Err(e) => Err(format!("{f}: {e}")),
        }
    }

    fn revisions_from_json(v: &serde_json::Value) -> Result<SessionRevisions, String> {
        let highest = v.get("highest").and_then(|h| h.as_u64()).ok_or("revision store entry has no integer highest")?;
        let final_revision = match v.get("final") {
            None | Some(serde_json::Value::Null) => None,
            Some(f) => Some(f.as_u64().ok_or("revision store entry has a non-integer final")?),
        };
        Ok(SessionRevisions { highest, final_revision })
    }

    /// The token's `sessionRef`, read without verifying it: only to find the
    /// session's entry in the revision store.
    fn unverified_session_ref(token: &str) -> Option<String> {
        use base64::Engine;
        let payload = token.trim().split('.').nth(1)?;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).ok()?;
        let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        v.get("sessionRef")?.as_str().map(str::to_owned)
    }

    fn headline(r: &BrowserReport, accept_provisional: bool) -> &'static str {
        match (r.is_valid(), r.is_final(), accept_provisional) {
            (false, _, _) => "FAILED",
            (true, true, _) => "VERIFIED",
            (true, false, true) => "VERIFIED (not final: accepted with --accept-provisional)",
            (true, false, false) => "INCONCLUSIVE (not final: not a pass for a gated action)",
        }
    }

    fn stage_name(r: &BrowserReport) -> Option<&'static str> {
        r.stage().map(|s| match s {
            VerdictStage::Provisional => "provisional",
            VerdictStage::Final => "final",
        })
    }

    fn print_human(r: &BrowserReport, accept_provisional: bool) {
        println!("browser verdict: {}", headline(r, accept_provisional));
        if let Some(c) = &r.claims {
            let f = |k: &str| c.get(k).map(|v| super::sanitize_terminal(&v.to_string())).unwrap_or_else(|| "-".into());
            println!(
                "  v={} sessionRef={} alarm={} confidence={} country={} modelVersion={}",
                r.version.unwrap_or(0), f("sessionRef"), f("alarm"), f("confidence"), f("country"), f("modelVersion")
            );
        }
        if let (Some(stage), Some(rev)) = (stage_name(r), r.revision()) {
            println!("  stage={stage} revision={rev}{}", if r.incomplete() { " incomplete" } else { "" });
        }
        if let Some(l) = r.location() {
            match (l.lat, l.lon, l.accuracy_m) {
                (Some(lat), Some(lon), Some(acc)) => {
                    println!("  location (signed): lat={lat} lon={lon} accuracyM={acc} check={}", l.check.as_str())
                }
                _ => println!("  location (signed): check={}  (no coordinates)", l.check.as_str()),
            }
            if l.check == LocationCheck::Pending {
                println!("    the full location check comes with the final verdict");
            }
        }
        if let Some(m) = r.client_net_match() {
            println!("  clientNetMatch (signed): {m}{}", if m { "" } else { "  (report came from a different network than the partner saw)" });
        }
        if let Some(lid) = &r.lid {
            println!("  licence (from the challenge): {}", super::sanitize_terminal(lid));
        }
        for c in &r.checks {
            println!("    [{:>11}] {:<22} {}", c.status.tag(), c.name, super::sanitize_terminal(&c.detail));
        }
    }

    fn to_json(r: &BrowserReport, accept_provisional: bool) -> String {
        let checks: Vec<_> = r
            .checks
            .iter()
            .map(|c| serde_json::json!({ "name": c.name, "status": c.status.tag(), "detail": c.detail }))
            .collect();
        serde_json::to_string_pretty(&serde_json::json!({
            "valid": r.is_valid(),
            "verdict": headline(r, accept_provisional).split(' ').next(),
            "passes_gate": r.passes_gate(accept_provisional),
            "version": r.version,
            "stage": stage_name(r),
            "revision": r.revision(),
            "incomplete": (r.version == Some(4) || r.stage().is_some()).then(|| r.incomplete()),
            "location": r.location().map(|l| serde_json::json!({
                "lat": l.lat, "lon": l.lon, "accuracyM": l.accuracy_m, "check": l.check.as_str(),
            })),
            "lid": r.lid,
            "manifest_seq": r.manifest_seq,
            "client_net_match": r.client_net_match(),
            "claims": r.claims,
            "checks": checks,
        }))
        .expect("serialisable")
    }
}

// ===========================================================================
// `octet-verify tlog`: an entry is in octet's transparency log (offline).
// See VERIFICATION-SPEC.md, "Transparency log inclusion".
// ===========================================================================

#[cfg(not(feature = "browser"))]
fn tlog_dispatch(_argv: &[String]) -> ExitCode {
    eprintln!("error: the `tlog` subcommand requires a build with the `browser` feature.\n\n    cargo build --features browser");
    ExitCode::from(2)
}

#[cfg(feature = "browser")]
fn tlog_dispatch(argv: &[String]) -> ExitCode {
    match tlog_cli::run(argv) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}\n\nrun `octet-verify tlog --help` for usage");
            ExitCode::from(2)
        }
    }
}

#[cfg(feature = "browser")]
mod tlog_cli {
    use octet_verify::browser::{parse_roots, BrowserCheck, BrowserStatus, PINNED_ROOTS_JSON};
    use octet_verify::tlog::*;
    use serde_json::{json, Value};
    use std::process::ExitCode;
    use BrowserStatus::*;

    const HELP: &str = "\
octet-verify tlog — check offline that an entry is in octet's transparency log

USAGE:
    octet-verify tlog <bundle.json|-> [options]

The bundle is the log's offline proof, {v, index, size, entry, path, checkpoint}.
The check: the checkpoint is signed by the log key and cosigned by a witness
quorum (by default, the log's witness), the entry's leaf hash leads through path to
the checkpoint's root, and the entry is a canonical manifest or release entry.

OPTIONS:
    --manifest <url|file>      A root manifest JWS: take the log key from its
                               logKeys, after checking it with the pinned roots.
                               A manifest that lists no logKeys falls back to the
                               key built into this binary.
    --roots <file>             octet's pinned offline roots ({\"roots\":[...]}).
                               Default: the roots built into this binary.
    --log-vkey <vkey>          Use this log key (C2SP vkey) instead. Repeatable.
                               Default: the key built into this binary,
                               log.octetproof.com/browser+7cbbf8dc.
    --witness <vkey>           A witness key (cosignature type 0x04). Repeatable.
                               Default: the log's witness built into this binary,
                               witness.octetproof.com/octet-verify+33161baf.
    --quorum <n>               How many of the witnesses must have cosigned.
                               Default 1. --quorum 0 requires no cosignature
                               (offline or test use; reported NOT-CHECKED).
    --state <file>             The tree head kept from before, {origin, size, root}.
                               A checkpoint of another size is accepted only with
                               --consistency; the file is created on first use and
                               moved forward after each verified check.
    --consistency <file>       An RFC 9162 consistency proof between the kept
                               tree head and the bundle's checkpoint,
                               {first, second, first_root, second_root, proof}.
    --sha256 <hex>             The entry must record this SHA-256: a file of a
                               release entry, or a manifest entry's JWS.
    --artifact <file>          As --sha256, hashing this file (a manifest JWS is
                               hashed trimmed, as the log records it).
    --name <file name>         With --sha256/--artifact: the release file name.
    --now <unix-seconds>       Verification time (default: now); a cosignature
                               more than 5 minutes later is refused.
    --accept-alg <names>       Accept only these signature algorithms (comma-separated,
                               repeatable).
    --deny-alg <names>         Refuse these: an algorithm-policy check FAILS when the
                               checkpoint (ed25519) or the manifest (ecdsa-p256-sha256)
                               used one. OCTET_VERIFY_ACCEPT_ALG /
                               OCTET_VERIFY_DENY_ALG set the same for every run.
    --json                     Machine-readable output.

Exit codes: 0 verified, 1 a check failed, 2 usage/IO error.
";

    pub fn run(argv: &[String]) -> Result<ExitCode, String> {
        let (mut bundle_src, mut manifest_src, mut roots_file) = (None, None, None);
        let (mut vkeys, mut witnesses, mut quorum) = (Vec::new(), Vec::new(), None::<usize>);
        let (mut state_file, mut consistency_file, mut want_sha, mut artifact, mut want_name) = (None, None, None, None, None);
        let (mut now, mut json) = (None, false);
        let mut crypto = super::crypto_policy_from_env()?;
        let mut it = argv.iter();
        while let Some(a) = it.next() {
            let mut val = || it.next().cloned().ok_or_else(|| format!("{a} needs a value"));
            match a.as_str() {
                "-h" | "--help" => {
                    print!("{HELP}");
                    return Ok(ExitCode::SUCCESS);
                }
                "--manifest" => manifest_src = Some(val()?),
                "--roots" => roots_file = Some(val()?),
                "--log-vkey" => vkeys.push(NoteKey::from_vkey(&val()?).map_err(|e| format!("--log-vkey: {e}"))?),
                "--witness" => witnesses.push(NoteKey::from_vkey(&val()?).map_err(|e| format!("--witness: {e}"))?),
                "--quorum" => quorum = Some(val()?.parse().map_err(|e| format!("bad --quorum: {e}"))?),
                "--state" => state_file = Some(val()?),
                "--consistency" => consistency_file = Some(val()?),
                "--sha256" => want_sha = Some(val()?.to_ascii_lowercase()),
                "--artifact" => artifact = Some(val()?),
                "--accept-alg" | "--deny-alg" => super::apply_crypto_flag(&mut crypto, a, &val()?)?,
                "--name" => want_name = Some(val()?),
                "--now" => now = Some(val()?.parse::<u64>().map_err(|e| format!("bad --now: {e}"))?),
                "--json" => json = true,
                s if s.starts_with("--") => return Err(format!("unknown flag: {s}")),
                s if bundle_src.is_none() => bundle_src = Some(s.to_owned()),
                s => return Err(format!("unexpected argument: {s}")),
            }
        }
        let bundle_src = bundle_src.ok_or("missing <bundle.json>")?;
        if manifest_src.is_some() && !vkeys.is_empty() {
            return Err("pass --manifest or --log-vkey, not both".into());
        }
        if witnesses.iter().any(|w| w.sig_type != 4) || vkeys.iter().any(|k| k.sig_type != 1) {
            return Err("a --witness key is a cosignature key (0x04), a --log-vkey a log key (0x01)".into());
        }
        // The log requires its witness's cosignature: so does this check, unless
        // --quorum 0 says otherwise.
        let quorum = quorum.unwrap_or(1);
        if witnesses.is_empty() && quorum > 0 {
            witnesses.push(NoteKey::from_vkey(PROD_WITNESS_VKEY).expect("the built-in witness vkey parses"));
        }
        if quorum > witnesses.len() {
            return Err(format!("--quorum {quorum} is more than the {} witness keys", witnesses.len()));
        }
        if consistency_file.is_some() && state_file.is_none() {
            return Err("--consistency needs --state (the tree head it starts from)".into());
        }
        if want_sha.is_some() && artifact.is_some() {
            return Err("pass --sha256 or --artifact, not both".into());
        }
        if want_name.is_some() && want_sha.is_none() && artifact.is_none() {
            return Err("--name needs --sha256 or --artifact".into());
        }
        if want_sha.as_deref().is_some_and(|h| h.len() != 64 || !h.bytes().all(|c| c.is_ascii_hexdigit())) {
            return Err("--sha256 must be 64 hex digits".into());
        }
        let bundle_text = if bundle_src == "-" {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(|e| format!("stdin: {e}"))?;
            s
        } else {
            std::fs::read_to_string(&bundle_src).map_err(|e| format!("{bundle_src}: {e}"))?
        };
        let artifact_bytes = match &artifact {
            Some(f) => Some(std::fs::read(f).map_err(|e| format!("{f}: {e}"))?),
            None => None,
        };
        let consistency = match &consistency_file {
            Some(f) => Some(parse_consistency(&std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?).map_err(|e| format!("{f}: {e}"))?),
            None => None,
        };
        let kept = match &state_file {
            Some(f) => match std::fs::read_to_string(f) {
                Ok(t) => Some(read_state(&t).map_err(|e| format!("{f}: {e}"))?),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("{f}: {e}")),
            },
            None => None,
        };
        let now = now.unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()));

        let mut checks = Vec::new();
        let mut check = |name, status, detail: String| checks.push(BrowserCheck { name, status, detail });
        if quorum == 0 {
            check("witness", NotChecked, "--quorum 0: no witness cosignature is required".into());
        }

        // The log key.
        let logs = if !vkeys.is_empty() {
            check("log-key", NotChecked, format!("given with --log-vkey, not vouched for by a root manifest: {}", list_vkeys(&vkeys)));
            vkeys
        } else {
            let pinned = NoteKey::from_vkey(PROD_LOG_VKEY).expect("the built-in vkey parses");
            match &manifest_src {
                None => {
                    check("log-key", NotChecked, format!("built into this binary, no --manifest: {PROD_LOG_VKEY}"));
                    vec![pinned]
                }
                Some(src) => {
                    let roots_json = match &roots_file {
                        Some(f) => std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?,
                        None => PINNED_ROOTS_JSON.to_string(),
                    };
                    let roots = parse_roots(&roots_json).map_err(|e| format!("roots: {e}"))?;
                    let jws = super::browser_cli::load_text(src)?;
                    match log_keys_from_manifest(&jws, &roots) {
                        Ok((m, keys)) if keys.is_empty() => {
                            check("log-key", NotChecked, format!(
                                "the root manifest (seq {}) lists no logKeys; using the key built into this binary: {PROD_LOG_VKEY}", m.seq));
                            vec![pinned]
                        }
                        Ok((m, keys)) => {
                            check("log-key", Verified, format!("from the root manifest seq {} (signed by {}): {}", m.seq, m.root_kid, list_vkeys(&keys)));
                            keys
                        }
                        Err(e) => {
                            check("log-key", Failed, format!("root manifest: {e}"));
                            Vec::new()
                        }
                    }
                }
            }
        };

        // The bundle: checkpoint, inclusion, entry.
        let policy = CheckpointPolicy { logs, witnesses, quorum, now_unix: Some(now) };
        let verified = match parse_bundle(&bundle_text) {
            Err(e) => {
                check("inclusion", Failed, e);
                None
            }
            Ok(_) if policy.logs.is_empty() => {
                check("inclusion", NotChecked, "no log key to check the checkpoint with".into());
                None
            }
            Ok(b) => match verify_bundle(&b, &policy) {
                Ok(v) => {
                    let h = &v.checkpoint.head;
                    let cos = if policy.witnesses.is_empty() {
                        "no witnesses pinned".to_string()
                    } else {
                        let names: Vec<&str> = v.checkpoint.cosigned.iter().map(|(n, _)| n.as_str()).collect();
                        format!("cosigned by {} of {} witnesses (quorum {}): {}", names.len(), policy.witnesses.len(), quorum, names.join(", "))
                    };
                    check("checkpoint", Verified, format!("{} size {} root {}; {cos}", h.origin, h.size, h.root_b64()));
                    check("inclusion", Verified, format!("leaf {} of {}: {} entry", v.index, h.size, v.entry.kind()));
                    Some(v)
                }
                Err(e) => {
                    check("inclusion", Failed, e);
                    None
                }
            },
        };

        // What the entry records.
        if let Some(v) = &verified {
            let want = want_sha.clone().or_else(|| {
                artifact_bytes.as_ref().and_then(|b| match (&v.entry, std::str::from_utf8(b)) {
                    (Entry::Manifest { .. }, Ok(text)) => Some(manifest_sha256(text)),
                    // Trimmed, and it must be a compact JWS.
                    (Entry::List { .. }, text) => match text.map_err(|_| "the list is not UTF-8".to_string()).and_then(list_sha256) {
                        Ok(h) => Some(h),
                        Err(e) => {
                            check("artifact", Failed, e);
                            None
                        }
                    },
                    _ => Some(to_hex(&<sha2::Sha256 as sha2::Digest>::digest(b))),
                })
            });
            if let Some(want) = want {
                match (&v.entry, &want_name) {
                    (Entry::Manifest { sha256, seq, .. }, None) if *sha256 == want => {
                        check("artifact", Verified, format!("the root manifest seq {seq}, sha256 {want}"))
                    }
                    (Entry::Manifest { .. }, Some(_)) => check("artifact", Failed, "--name applies to a release entry; this is a manifest entry".into()),
                    (Entry::Release { tag, files, .. }, name) => {
                        match files.iter().find(|(n, h)| **h == want && name.as_ref().is_none_or(|w| w == *n)) {
                            Some((n, _)) => check("artifact", Verified, format!("{n} of release {tag}, sha256 {want}")),
                            None => check("artifact", Failed, format!(
                                "sha256 {want} is not {} in release {tag}",
                                name.as_ref().map_or("a file".to_string(), |n| format!("the file {n:?}")))),
                        }
                    }
                    (Entry::Manifest { seq, .. }, None) => {
                        check("artifact", Failed, format!("the entry records root manifest seq {seq} with another sha256"))
                    }
                    (Entry::List { list, env, seq, sha256 }, None) if *sha256 == want => {
                        check("artifact", Verified, format!("the {list} list seq {seq} ({env}), sha256 {want}"))
                    }
                    (Entry::List { list, env, seq, .. }, None) => {
                        check("artifact", Failed, format!("the entry records the {list} list seq {seq} ({env}) with another sha256"))
                    }
                    (Entry::List { .. }, Some(_)) => check("artifact", Failed, "--name applies to a release entry; this is a list entry".into()),
                    (other, _) => check("artifact", Failed, format!("this verifier cannot match an artifact to a {} entry", other.kind())),
                }
            }
        }

        // Consistency with the tree head kept from before.
        let mut new_state = None;
        if let Some(v) = &verified {
            let head = &v.checkpoint.head;
            match (&state_file, &kept) {
                (None, _) => check("consistency", NotChecked, "no --state: a checkpoint that forks from one seen before is not detected".into()),
                (Some(_), None) => {
                    check("consistency", NotChecked, format!("first use: keeping size {} as the tree head to check later ones against", head.size));
                    new_state = Some(head.clone());
                }
                (Some(_), Some(k)) => match check_consistency(k, head, consistency.as_ref()) {
                    Ok(()) if head.size > k.size => {
                        check("consistency", Verified, format!("size {} extends the kept size {}", head.size, k.size));
                        new_state = Some(head.clone());
                    }
                    Ok(()) if head.size < k.size => {
                        check("consistency", Verified, format!("size {} is a prefix of the kept size {}", head.size, k.size))
                    }
                    Ok(()) => check("consistency", Verified, format!("the kept tree head, size {}", k.size)),
                    Err(e) => check("consistency", Failed, e),
                },
            }
        }

        // The log's notes and cosignatures are Ed25519; a manifest that gave the
        // log key is ES256.
        let mut used = Vec::new();
        if checks.iter().any(|c| c.name == "checkpoint" && c.status == Verified) {
            used.push(octet_verify::sigalg::SigAlg::Ed25519);
        }
        if manifest_src.is_some() && checks.iter().any(|c| c.name == "log-key" && c.status == Verified) {
            used.push(octet_verify::sigalg::SigAlg::EcdsaP256Sha256);
        }
        if let Some(c) = super::browser_algorithm_policy_check(&crypto.algorithms, &used) {
            checks.push(c);
        }
        let ok = verified.is_some() && !checks.iter().any(|c| c.status == Failed);
        if let (true, Some(f), Some(h)) = (ok, &state_file, &new_state) {
            let text = serde_json::to_string_pretty(&json!({ "origin": h.origin, "size": h.size, "root": h.root_b64() })).expect("serialisable");
            std::fs::write(f, format!("{text}\n")).map_err(|e| format!("{f}: {e}"))?;
        }
        if json {
            println!("{}", to_json(ok, &checks, verified.as_ref()));
        } else {
            println!("tlog: {}", if ok { "VERIFIED" } else { "FAILED" });
            if let Some(v) = &verified {
                println!("  {}", super::sanitize_terminal(&describe(&v.entry)));
            }
            for c in &checks {
                println!("    [{:>11}] {:<12} {}", c.status.tag(), c.name, super::sanitize_terminal(&c.detail));
            }
        }
        Ok(if ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
    }

    fn list_vkeys(keys: &[NoteKey]) -> String {
        keys.iter().map(NoteKey::vkey).collect::<Vec<_>>().join(", ")
    }

    fn read_state(text: &str) -> Result<TreeHead, String> {
        let v: Value = serde_json::from_str(text).map_err(|_| "not a tree head {origin, size, root}")?;
        let bad = || "not a tree head {origin, size, root}".to_string();
        let origin = v.get("origin").and_then(Value::as_str).ok_or_else(bad)?;
        let size = v.get("size").and_then(Value::as_u64).ok_or_else(bad)?;
        let root = v.get("root").and_then(Value::as_str).ok_or_else(bad)?;
        let root = parse_checkpoint_text(&format!("{origin}\n{size}\n{root}\n"))?.root;
        Ok(TreeHead { origin: origin.to_owned(), size, root })
    }

    fn describe(e: &Entry) -> String {
        match e {
            Entry::Manifest { seq, iat, kid, sha256 } => format!("root manifest seq {seq}, iat {iat}, signed by {kid}, sha256 {sha256}"),
            Entry::Release { tag, commit, files } => format!("release {tag}, commit {commit}, {} files", files.len()),
            Entry::List { list, env, seq, sha256 } => format!("{list} list seq {seq} ({env}), sha256 {sha256}"),
            other => format!("{} entry", other.kind()),
        }
    }

    fn entry_json(e: &Entry) -> Value {
        match e {
            Entry::Manifest { seq, iat, kid, sha256 } => json!({ "kind": "manifest", "seq": seq, "iat": iat, "kid": kid, "sha256": sha256 }),
            Entry::Release { tag, commit, files } => json!({ "kind": "release", "tag": tag, "commit": commit, "files": files }),
            Entry::List { list, env, seq, sha256 } => json!({ "kind": "list", "list": list, "env": env, "seq": seq, "sha256": sha256 }),
            other => json!({ "kind": other.kind() }),
        }
    }

    fn to_json(ok: bool, checks: &[BrowserCheck], v: Option<&VerifiedBundle>) -> String {
        let checks: Vec<_> = checks.iter().map(|c| json!({ "name": c.name, "status": c.status.tag(), "detail": c.detail })).collect();
        serde_json::to_string_pretty(&json!({
            "valid": ok,
            "index": v.map(|v| v.index),
            "checkpoint": v.map(|v| json!({
                "origin": v.checkpoint.head.origin, "size": v.checkpoint.head.size, "root": v.checkpoint.head.root_b64(),
                "log_vkey": v.checkpoint.log_vkey,
                "cosigned": v.checkpoint.cosigned.iter().map(|(n, t)| json!({ "witness": n, "time": t })).collect::<Vec<_>>(),
            })),
            "entry": v.map(|v| entry_json(&v.entry)),
            "checks": checks,
        }))
        .expect("serialisable")
    }
}

#[cfg(test)]
mod tests {
    /// `--at` / `--window` instants: RFC 3339 with `Z` or an offset, optional
    /// fractional seconds, or Unix milliseconds.
    #[test]
    fn parse_instant_accepts_rfc3339_and_unix_ms() {
        use super::parse_instant_ms as p;
        assert_eq!(p("1970-01-01T00:00:00Z"), Ok(0));
        assert_eq!(p("2026-07-29T11:42:21Z"), Ok(1_785_325_341_000));
        assert_eq!(p("2026-07-29T11:42:21.355Z"), Ok(1_785_325_341_355));
        assert_eq!(p("2026-07-29T11:42:21.3554Z"), Ok(1_785_325_341_355)); // beyond ms: truncated
        assert_eq!(p("2026-07-29T13:42:21+02:00"), Ok(1_785_325_341_000));
        assert_eq!(p("2026-07-29T06:12:21-05:30"), Ok(1_785_325_341_000));
        assert_eq!(p("2024-02-29T00:00:00Z"), Ok(1_709_164_800_000)); // leap day
        assert_eq!(p("1785325341355"), Ok(1_785_325_341_355));
        for bad in [
            "", "2026-07-29", "2026-07-29T11:42:21", "2026-02-30T00:00:00Z", "2025-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z", "2026-07-29T24:00:00Z", "2026-07-29T11:42:21.Z", "2026-07-29T11:42:21+0200",
            "-1", "1.5",
        ] {
            assert!(p(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn parse_window_needs_two_ordered_instants() {
        use super::parse_window as w;
        let ok = w("2026-07-29T11:37:21Z/2026-07-29T17:42:21Z").unwrap();
        assert_eq!((ok.not_before_ms, ok.not_after_ms), (1_785_325_041_000, 1_785_346_941_000));
        assert!(w("1000/1000").is_ok()); // a zero-length window is an instant
        assert!(w("2026-07-29T17:42:21Z/2026-07-29T11:37:21Z").is_err()); // reversed
        assert!(w("2026-07-29T11:37:21Z").is_err()); // one bound
    }

    use super::{json_escape, parse_query_region_spec, sanitize_terminal, wire_check};
    use octet_verify::verify::{query_region_ref, Status};

    /// The `--expect-query-region` spec parser maps to the same `ProofRegion` the
    /// SDK/engine bind, so `query_region_ref` of the parsed region equals the
    /// proof's bound `query_region`.
    #[test]
    fn expect_query_region_spec_parses_to_canonical_refs() {
        // country / subdivision → uppercased ISO bytes.
        let c = query_region_ref(&parse_query_region_spec("country:at").unwrap()).unwrap();
        assert_eq!((c.region_type, c.region_id.as_slice()), (2, b"AT".as_slice()));
        let s = query_region_ref(&parse_query_region_spec("subdivision:us-ny").unwrap()).unwrap();
        assert_eq!((s.region_type, s.region_id.as_slice()), (7, b"US-NY".as_slice()));

        // earth → default 10000 m altitude, f64-be.
        let e = query_region_ref(&parse_query_region_spec("earth").unwrap()).unwrap();
        assert_eq!((e.region_type, e.region_id.as_slice()), (1, 10000.0f64.to_be_bytes().as_slice()));

        // disc → ellipse(lat,lon,r,r,+0.0), a 32-byte digest; and the same disc via
        // the explicit ellipse spec gives an identical digest.
        let d = query_region_ref(&parse_query_region_spec("disc:48.2082,16.3738,1500.5").unwrap()).unwrap();
        assert_eq!(d.region_type, 4);
        assert_eq!(d.region_id.len(), 32);
        let el = query_region_ref(&parse_query_region_spec("ellipse:48.2082,16.3738,1500.5,1500.5,0").unwrap()).unwrap();
        assert_eq!(d.region_id, el.region_id, "disc == ellipse(r,r,+0.0)");

        // cellset → the type-8 digest; tokens and 16-digit hex ids are the same
        // cells, inline or from a file; a non-canonical set is refused, not normalised.
        let want = octet_verify::s2::cell_set_digest(&[0x4876_04c4_0000_0000, 0x4876_04cd_0000_0000]).to_vec();
        let t = query_region_ref(&parse_query_region_spec("cellset:487604c4,487604cd").unwrap()).unwrap();
        assert_eq!((t.region_type, &t.region_id), (8, &want));
        let file = std::env::temp_dir().join(format!("octet-verify-cellset-{}.txt", std::process::id()));
        std::fs::write(&file, "487604c400000000\n487604CD00000000\n").unwrap();
        let f = query_region_ref(&parse_query_region_spec(&format!("cellset:@{}", file.display())).unwrap()).unwrap();
        let _ = std::fs::remove_file(&file);
        assert_eq!(f.region_id, want);
        assert!(parse_query_region_spec("cellset:487604cd,487604c4").unwrap_err().contains("not canonical"));
        assert!(parse_query_region_spec("cellset:zz").is_err());
        assert!(parse_query_region_spec("cellset:").is_err());

        // bad specs error, city is unbound.
        assert!(parse_query_region_spec("nonsense").is_err());
        assert!(parse_query_region_spec("disc:1,2").is_err());
        // city:… parses to a region, but it has no bound reference.
        assert!(parse_query_region_spec("country:").unwrap().region.is_some());
    }

    /// Attacker-controlled strings (stage names, region labels, backend ids)
    /// flow into `detail` and the JSON output. ESC (0x1b) drives ANSI/OSC
    /// terminal sequences and raw control bytes break strict JSON parsers; both
    /// must be escaped, never passed through.
    #[test]
    fn json_escape_neutralizes_control_and_ansi_bytes() {
        let nasty = "ok\u{1b}]0;pwned\u{07}\n\t\"q";
        let e = json_escape(nasty);
        assert!(!e.chars().any(|c| (c as u32) < 0x20), "no raw control byte survives");
        assert!(e.contains("\\u001b"), "ESC escaped as \\u001b");
        assert!(e.contains("\\u0007"), "BEL escaped as \\u0007");
        assert!(e.contains("\\n") && e.contains("\\t") && e.contains("\\\""));
    }

    /// Human output goes straight to a terminal, so it is the primary
    /// terminal-injection surface: control bytes must be rendered visible.
    #[test]
    fn sanitize_terminal_renders_escape_bytes_visible() {
        let s = sanitize_terminal("region\u{1b}[31mRED\u{7f}");
        assert!(!s.contains('\u{1b}'), "ESC must not reach the terminal");
        assert!(s.contains("\\x1b"));
        assert!(s.contains("\\x7f"), "DEL escaped too");
    }

    /// The intent of the wire-format guard: a smuggled duplicate of a
    /// non-repeated field produces a FAIL check (→ proof INVALID), while a clean
    /// proof and a legitimately-repeated field (stage_attestations, field 10)
    /// produce PASS.
    #[test]
    fn wire_check_fails_on_duplicate_singular_field_only() {
        // duplicate timestamp_ms (field 7) → Fail, names the field.
        let dup = wire_check(&[0x38, 0x01, 0x38, 0x02]);
        assert_eq!(dup.status, Status::Fail);
        assert!(dup.detail.contains("timestamp_ms"));

        // clean single field → Pass.
        assert_eq!(wire_check(&[0x38, 0x01]).status, Status::Pass);

        // repeated stage_attestations (field 10) → Pass (not a singular field).
        assert_eq!(wire_check(&[0x52, 0x00, 0x52, 0x00]).status, Status::Pass);
    }

    /// `--expect-region-contains` parsing: accepts "lat,lon" (with whitespace),
    /// rejects a missing comma, non-numbers, and out-of-range coordinates.
    #[test]
    fn parse_latlon_accepts_valid_rejects_malformed_and_out_of_range() {
        use super::parse_latlon;
        assert_eq!(parse_latlon("37.7749,-122.4194").unwrap(), (37.7749, -122.4194, None));
        assert_eq!(parse_latlon("  37.77 , -122.42 ").unwrap(), (37.77, -122.42, None));
        assert_eq!(parse_latlon("51.5,-0.12,-45.5").unwrap(), (51.5, -0.12, Some(-45.5)));
        assert!(parse_latlon("51.5,-0.12,high").is_err()); // non-number height
        assert!(parse_latlon("51.5,-0.12,inf").is_err()); // non-finite height
        assert!(parse_latlon("51.5,-0.12,1,2").is_err()); // too many parts
        assert!(parse_latlon("37.77").is_err()); // no comma
        assert!(parse_latlon("north,-122.4").is_err()); // non-number
        assert!(parse_latlon("91.0,0.0").is_err()); // lat out of range
        assert!(parse_latlon("0.0,181.0").is_err()); // lon out of range
    }

    /// `--android-app-identity` parsing: "package,cert_sha256_hex".
    #[test]
    fn parse_android_identity_parses_and_validates() {
        use super::parse_android_identity;
        let hex = "ab".repeat(32); // 64 hex chars
        let (pkg, cert) = parse_android_identity(&format!("com.example.app,{hex}")).unwrap();
        assert_eq!(pkg, "com.example.app");
        assert_eq!(cert, [0xabu8; 32]);
        assert!(parse_android_identity(&format!("  com.x , {hex} ")).is_ok()); // whitespace ok
        assert!(parse_android_identity("com.example.app").is_err()); // no comma
        assert!(parse_android_identity(&format!(",{hex}")).is_err()); // empty package
        assert!(parse_android_identity("com.x,zz").is_err()); // not hex / wrong length
        assert!(parse_android_identity(&format!("com.x,{}", "ab".repeat(31))).is_err()); // 62 chars
    }

    /// (rec): a --hardware-pubkey that disagrees with the proof's own
    /// attested certificate_chain[0] is refused — you cannot verify against a key
    /// other than the attested one when the proof carries an attestation.
    #[test]
    fn resolve_hardware_key_rejects_a_conflicting_hardware_pubkey() {
        use octet_verify::navigate::{DeviceAttestation, LocationProof};
        use p256::ecdsa::SigningKey;

        let sec1 = |seed: u8| {
            SigningKey::from_slice(&[seed; 32])
                .unwrap()
                .verifying_key()
                .to_sec1_bytes()
                .to_vec()
        };
        let a = sec1(1);
        let b = sec1(2);
        assert_ne!(a, b);

        let dir = std::env::temp_dir().join("octet-verify-test-resolve-hw");
        std::fs::create_dir_all(&dir).unwrap();
        let a_path = dir.join("a.sec1");
        std::fs::write(&a_path, &a).unwrap();
        let a_path = a_path.to_str().unwrap();

        // certificate_chain[0] = an iOS-style raw SE key (parses as SEC1).
        let proof = |chain0: Vec<u8>| LocationProof {
            device_attestation: Some(DeviceAttestation {
                certificate_chain: vec![chain0],
                ..Default::default()
            }),
            ..Default::default()
        };

        // Flag A vs chain B → conflict (refused).
        let err = super::resolve_hardware_key(&proof(b), Some(a_path)).unwrap_err();
        assert!(err.to_string().contains("conflicts with certificate_chain"), "{err}");

        // Flag A vs chain A → agree, resolves.
        let (key, source) = super::resolve_hardware_key(&proof(a.clone()), Some(a_path)).unwrap();
        assert!(key.is_some());
        assert_eq!(source, "--hardware-pubkey");

        // No chain → flag used, no conflict possible.
        let (key, _) = super::resolve_hardware_key(&LocationProof::default(), Some(a_path)).unwrap();
        assert!(key.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
