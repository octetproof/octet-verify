//! The verification recipe and its report.
//!
//! What this checks, and why each is honest about its limits, is documented in
//! `VERIFICATION-SPEC.md`. The recipe mirrors the SDK's actual proof-generation
//! code (not the older design doc): the stage attestation chain links each
//! stage to the *previous stage's `data_hash`*, the final `proofAssembly` stage
//! binds every prior signature, and the visible commitment / nullifier / ZK
//! bytes are bound by their own stage hashes. There is no separate "envelope"
//! signature in the wire format; whole-proof, device-identity binding comes
//! from the optional Ed25519 transport signature (see [`verify_transport`]).
//!
//! Crucially, v1 does NOT validate the hardware key up to a Google/Apple
//! attestation root. The stage chain is therefore verified against the key the
//! proof carries — proving internal consistency and that one key signed the
//! whole chain, but not (on its own) that the key is genuine device hardware.
//! That gap is reported as a NOT-CHECKED line so a reader is never misled.

use crate::crypto::{self, Ed25519VerifyingKey, P256VerifyingKey, SigEncoding};
use crate::navigate::{LocationProof, LocationProofVerdict, ProofLevel, StageAttestation};

/// Outcome of a single check.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    /// Verified.
    Pass,
    /// Verified to be wrong — the proof is rejected.
    Fail,
    /// Notable but not disqualifying.
    Warn,
    /// Deliberately not performed in this build; assurance not claimed.
    NotChecked,
}

impl Status {
    pub fn tag(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Warn => "WARN",
            Status::NotChecked => "NOT-CHECKED",
        }
    }
}

/// A named check and its result.
pub struct Check {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
}

/// The device's inside/outside verdict for the claimed region, exposed **only**
/// when it is cryptographically bound (octet-semantic-binding-v2,). The
/// trichotomy is preserved — `Indeterminate` never collapses into a boolean, and
/// "no signed verdict" is `None` from [`Report::location_verdict`], distinct from
/// `Some(Outside)`.
///
/// Reading this out is **not** re-running detection: it is the device's own
/// assertion, cryptographically bound. Independent confirmation (region-membership
/// ZK) is a separate, deferred concern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignedLocationVerdict {
    Inside,
    Outside,
    Indeterminate,
}

/// The region a proof's `location_verdict` answers about, bound into the proof
/// under **octet-semantic-binding-v3**. It is a *reference* — the region's
/// `ProofRegion` oneof tag plus the v2 `region_id` bytes for that region (an ISO
/// code, an f64-be altitude, or a 32-byte geometry digest) — never the geometry.
/// A consumer computes the same reference for a region R it cares about (via
/// [`query_region_ref`]) and, when it equals this, reads the signed verdict as the
/// answer to `within(R)` directly. Exposed only when a proof verifies under v3 and
/// carries a well-formed, answered query; see [`Report::query_region`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryRegion {
    /// The `ProofRegion` oneof field number of the queried region (1..=7).
    pub region_type: u32,
    /// The v2 `region_id` bytes of that region.
    pub region_id: Vec<u8>,
}

/// The minimum signed `spoofing_verdict` tier a caller requires (see
/// [`VerifyOptions::require_verdict`]). Only the two acceptance tiers exist:
/// requiring SUSPICIOUS or NOT_PROVABLE would accept nothing a relying party
/// wants, and UNSPECIFIED is never a verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequiredVerdict {
    /// Only a signed VERIFIED verdict passes.
    Verified,
    /// A signed VERIFIED or PLAUSIBLE verdict passes.
    Plausible,
}

impl RequiredVerdict {
    /// Parse the CLI spelling: `verified` or `plausible` (case-insensitive).
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "verified" => Some(RequiredVerdict::Verified),
            "plausible" => Some(RequiredVerdict::Plausible),
            _ => None,
        }
    }

    /// True iff `v` is at or above this tier. UNSPECIFIED, SUSPICIOUS and
    /// NOT_PROVABLE never satisfy either tier.
    pub fn satisfied_by(self, v: LocationProofVerdict) -> bool {
        match self {
            RequiredVerdict::Verified => v == LocationProofVerdict::Verified,
            RequiredVerdict::Plausible => {
                matches!(v, LocationProofVerdict::Verified | LocationProofVerdict::Plausible)
            }
        }
    }

    fn label(self) -> &'static str {
        match self {
            RequiredVerdict::Verified => "VERIFIED",
            RequiredVerdict::Plausible => "PLAUSIBLE or better",
        }
    }
}

/// The wire name of a spoofing verdict, as the proto spells it.
pub fn spoofing_verdict_name(v: LocationProofVerdict) -> &'static str {
    match v {
        LocationProofVerdict::VerdictUnspecified => "VERDICT_UNSPECIFIED",
        LocationProofVerdict::Verified => "VERIFIED",
        LocationProofVerdict::Plausible => "PLAUSIBLE",
        LocationProofVerdict::Suspicious => "SUSPICIOUS",
        LocationProofVerdict::NotProvable => "NOT_PROVABLE",
    }
}

/// The full result of verifying one proof.
pub struct Report {
    pub checks: Vec<Check>,
    /// Whether the caller supplied a region expectation (`--expect-region` or
    /// `--expect-region-type`). Records intent that the `region-claim` /
    /// `region-type` check statuses alone can't convey (both read `Pass` when no
    /// expectation was given). Read via [`Report::region_asserted`].
    region_expectation: bool,
    /// The signed inside/outside verdict, set only when the semantic binding
    /// verified under **v2** and the proof carries a non-UNSPECIFIED verdict.
    /// `None` for v1 / unbound / UNSPECIFIED proofs — "no signed verdict",
    /// distinct from `Some(Outside)`. Read via [`Report::location_verdict`].
    location_verdict: Option<SignedLocationVerdict>,
    /// The bound queried region, set **only** when the proof verified under
    /// **octet-semantic-binding-v3** and carries a well-formed, answered query
    ///. `None` for v2/v1 proofs and for a v3 proof with no bound query (a
    /// background proof or a city query). Read via [`Report::query_region`].
    query_region: Option<QueryRegion>,
    /// The licence the proof commits to, set **only** when the proof verified
    /// under **octet-semantic-binding-v4** with a canonical licence id. `None`
    /// for v1-v3 proofs and for any failed binding. Read via
    /// [`Report::committed_license`].
    committed_license: Option<String>,
    /// How the claimed region discloses the device position (`claim-privacy`).
    /// Read via [`Report::claim_privacy`].
    claim_privacy: Option<crate::claim_privacy::ClaimPrivacy>,
    /// The signed spoofing verdict, set only when `semantic-binding` passed and
    /// the verdict is not UNSPECIFIED. Read via [`Report::spoofing_verdict`].
    spoofing_verdict: Option<LocationProofVerdict>,
    /// The proof's readable caller manifest (field 19), set only when the
    /// `caller-manifest` check passed. Read via [`Report::caller_manifest`].
    caller_manifest: Option<crate::navigate::CallerManifest>,
    /// The `octet-semantic-binding` version whose preimage matched the signed
    /// `semanticFields` stage (1-4). Read via [`Report::binding_version`].
    binding_version: Option<u8>,
    /// Signature algorithms a layer recorded beyond the core checks (an
    /// attestation chain's links). Read via [`Report::signature_algorithms`].
    recorded_algorithms: std::collections::BTreeSet<crate::sigalg::SigAlg>,
}

impl Report {
    fn new() -> Self {
        Report {
            checks: Vec::new(),
            region_expectation: false,
            location_verdict: None,
            query_region: None,
            committed_license: None,
            claim_privacy: None,
            spoofing_verdict: None,
            caller_manifest: None,
            binding_version: None,
            recorded_algorithms: Default::default(),
        }
    }

    /// The `octet-semantic-binding` version (1-4) whose preimage matched the
    /// signed `semanticFields` stage, even when a later rule on that version
    /// failed `semantic-binding`. `None` when the proof has no such stage or no
    /// version matched.
    pub fn binding_version(&self) -> Option<u8> {
        self.binding_version
    }

    /// The signature algorithms this verification checked and found valid:
    /// ECDSA P-256 for the device's stage signatures (`stage-signatures` PASS),
    /// Ed25519 for the transport envelope (`ed25519-transport` PASS), plus what
    /// a layer recorded, such as each link of a verified attestation chain.
    pub fn signature_algorithms(&self) -> Vec<crate::sigalg::SigAlg> {
        use crate::sigalg::SigAlg;
        let passed = |name: &str| self.checks.iter().any(|c| c.name == name && c.status == Status::Pass);
        let mut all = self.recorded_algorithms.clone();
        if passed("stage-signatures") {
            all.insert(SigAlg::EcdsaP256Sha256);
        }
        if passed("ed25519-transport") {
            all.insert(SigAlg::Ed25519);
        }
        all.into_iter().collect()
    }

    /// Record signature algorithms a layer verified on this proof's behalf
    /// (for example the links of an attestation chain), so
    /// [`crypto_policy_checks`] sees them.
    pub fn record_algorithms(&mut self, algs: &[crate::sigalg::SigAlg]) {
        self.recorded_algorithms.extend(algs.iter().copied());
    }

    /// The proof's readable caller manifest (`LocationProof` field 19): the
    /// committed entries, digests only. `Some` only when field 19 recomputed the
    /// signed `callerMetadata` stage (`caller-manifest` PASS); `None` when the
    /// proof carries none or it did not match. Each entry's `locator` is an
    /// unauthenticated hint even then: it is outside the signed preimage.
    pub fn caller_manifest(&self) -> Option<&crate::navigate::CallerManifest> {
        self.caller_manifest.as_ref()
    }

    fn add(&mut self, name: &'static str, status: Status, detail: impl Into<String>) {
        self.checks.push(Check { name, status, detail: detail.into() });
    }

    /// Restate `timestamp-binding` once `device-attestation-sig` (field 2) has
    /// PASSed. Field 2 signs `timestamp_ms` with the device key, so a gap to the
    /// signed stage time is no longer a sign of an edit: the SDK reads
    /// `timestamp_ms` when it starts building the proof, and the `proofAssembly`
    /// stage is signed after key signing and Play Integrity. A gap of up to
    /// [`DEVICE_SIGNED_TIMESTAMP_LEAD_MS`] with `timestamp_ms` first PASSes; a
    /// longer gap, or `timestamp_ms` after the stage time, stays a WARN. Does
    /// nothing when field 2 did not pass or there is no `timestamp-binding` line.
    pub fn settle_timestamp_binding(&mut self, proof: &LocationProof) {
        let signed = self.checks.iter().any(|c| c.name == "device-attestation-sig" && c.status == Status::Pass);
        let Some(sts) = signed_stage_time(proof) else { return };
        let Some(c) = self.checks.iter_mut().find(|c| c.name == "timestamp-binding") else { return };
        if !signed {
            return;
        }
        let lead_ms = sts.saturating_sub(proof.timestamp_ms);
        (c.status, c.detail) = if (0..=DEVICE_SIGNED_TIMESTAMP_LEAD_MS).contains(&lead_ms) {
            (Status::Pass, format!(
                "proof-level timestamp_ms (device-signed, field 2) precedes the signed stage time by {lead_ms} ms"))
        } else if lead_ms > 0 {
            (Status::Warn, format!(
                "proof-level timestamp_ms (device-signed, field 2) precedes the signed stage time by {lead_ms} ms, \
                 more than the {DEVICE_SIGNED_TIMESTAMP_LEAD_MS} ms proof assembly takes; freshness uses the signed stage time"))
        } else {
            (Status::Warn, format!(
                "proof-level timestamp_ms (device-signed, field 2) is {} ms after the signed stage time; \
                 freshness uses the signed stage time", lead_ms.unsigned_abs()))
        };
    }

    /// A proof is rejected iff at least one check actively failed. NOT-CHECKED
    /// and WARN never make a proof valid on their own, but they also do not
    /// reject it — the caller surfaces them so the assurance level is explicit.
    pub fn is_valid(&self) -> bool {
        !self.checks.iter().any(|c| c.status == Status::Fail)
    }

    pub fn count(&self, status: Status) -> usize {
        self.checks.iter().filter(|c| c.status == status).count()
    }

    /// True iff the cryptographic stage-signature check actually **passed** —
    /// not merely "did not fail". The iOS / no-hardware-key path leaves it
    /// `NotChecked`, which is not a pass. This is the bit that separates a proof
    /// whose signatures were verified from one that was only structurally sound.
    pub fn sigs_verified(&self) -> bool {
        self.checks
            .iter()
            .any(|c| c.name == "stage-signatures" && c.status == Status::Pass)
    }

    /// Authentic = not rejected, signatures cryptographically verified, **and**
    /// no caller content left unresolved. This is the bit an automated consumer
    /// should gate on. [`is_valid`] alone is `true` for an unverified-but-not-
    /// rejected proof (e.g. no key supplied, or required content not at hand), so
    /// it must never be treated as "authentic" on its own.
    ///
    /// [`is_valid`]: Report::is_valid
    pub fn is_authentic(&self) -> bool {
        self.is_valid() && self.sigs_verified() && self.content_resolved()
    }

    /// False iff a `caller-metadata` check reported `CONTENT_UNRESOLVED`: content
    /// was referenced but couldn't be read, or was required and not presented.
    /// Such a report is INCONCLUSIVE (exit 3) unless a check FAILed, and never
    /// VALID. True when the check is absent, so reports without caller metadata
    /// are unaffected.
    pub fn content_resolved(&self) -> bool {
        // WARN on this check is reserved for CONTENT_UNRESOLVED.
        !self.checks.iter().any(|c| c.name == "caller-metadata" && c.status == Status::Warn)
    }

    /// Append the result of [`crate::caller_metadata::check_caller_metadata`].
    pub fn add_caller_metadata(&mut self, r: crate::caller_metadata::CallerMetadataResult) {
        self.checks.push(r.check);
    }

    /// True iff the device's **hardware attestation** was affirmatively verified:
    /// the `app-attest` check passed (iOS Apple App Attest → Apple root) or the
    /// `attestation-root` check passed (Android key-attestation chain → Google
    /// root). A distinct, typed signal so an automated consumer never has to
    /// match check names by hand.
    ///
    /// Note: [`verify`] does **not** itself run the offline hardware-attestation
    /// layer — those checks come from `appattest_layer` (feature `appattest`) and
    /// must be appended to the report by the caller (as the CLI does). On a report
    /// from `verify` alone this is therefore always `false`; it becomes meaningful
    /// once the attestation checks are present. The per-proof field-2 signature
    /// (`device-attestation-sig`) is a separate check and is not folded in here.
    pub fn is_attested(&self) -> bool {
        self.checks
            .iter()
            .any(|c| matches!(c.name, "app-attest" | "attestation-root") && c.status == Status::Pass)
    }

    /// True iff the freshness check **passed** (`Status::Pass`) — the proof's
    /// signed timestamp is within the window set by [`VerifyOptions::max_age_s`].
    /// A `Warn` (signed time slightly in the future, within clock skew) is
    /// deliberately NOT treated as fresh; only a clean pass counts. Read
    /// distinctly from authenticity so a consumer can bind freshness to its own
    /// per-decision policy.
    pub fn is_fresh(&self) -> bool {
        self.checks
            .iter()
            .any(|c| c.name == "freshness" && c.status == Status::Pass)
    }

    /// True iff the caller supplied a region expectation (`--expect-region` or
    /// `--expect-region-type`) **and** every region assertion held: `region-claim`
    /// passed and, when a type was expected, `region-type` passed too.
    ///
    /// Distinct from `region-claim`'s raw status, which is `Pass` even when *no*
    /// expectation was given (it then merely reports the claimed region). An
    /// automated consumer asking "was the operator's region policy satisfied?"
    /// should read this rather than string-matching `checks`. Returns `false`
    /// when no expectation was supplied — nothing was asserted, so nothing was
    /// affirmatively satisfied.
    pub fn region_asserted(&self) -> bool {
        if !self.region_expectation {
            return false;
        }
        let claim_ok = self
            .checks
            .iter()
            .any(|c| c.name == "region-claim" && c.status == Status::Pass);
        // At most one `region-type` / `region-contains` check each; `all` is
        // vacuously true when the check is absent.
        let type_ok = self
            .checks
            .iter()
            .filter(|c| c.name == "region-type")
            .all(|c| c.status == Status::Pass);
        let contains_ok = self
            .checks
            .iter()
            .filter(|c| c.name == "region-contains")
            .all(|c| c.status == Status::Pass);
        claim_ok && type_ok && contains_ok
    }

    /// True iff the `semantic-binding` check **passed** — the spoofing verdict,
    /// claimed region, level, device-integrity status, and position commitment
    /// are the exact values that were signed. Those proof fields are only
    /// tamper-evident when this holds: a proof predating semantic-field binding
    /// reports the check `NotChecked` (the fields decode but aren't bound). A
    /// consumer that reads `spoofing_verdict` / `claimed_region` should gate on
    /// `is_authentic() && is_semantically_bound()` and fail closed otherwise.
    ///
    /// Returns **false** for a `city` or `earth` region under preimage v1:
    /// their geometry — city centre/radius, earth `max_altitude_meters` — is not
    /// covered by the v1 preimage, so the binding is reported `Warn`, not `Pass`,
    /// and a consumer that trusts `CityRegion` coordinates fails closed. Full v1
    /// geometry binding is the later `octet-semantic-binding-v2` lockstep pass.
    pub fn is_semantically_bound(&self) -> bool {
        self.checks
            .iter()
            .any(|c| c.name == "semantic-binding" && c.status == Status::Pass)
    }

    /// The device's **signed** inside/outside verdict for the claimed region
    ///, or `None` when there is no signed verdict — a v1 proof, an unbound
    /// proof, or a v2 proof whose verdict is `UNSPECIFIED`. `None` is distinct
    /// from `Some(Outside)`: a consumer that cannot tell those apart would read a
    /// verdict-less proof as a denial, so this deliberately preserves the
    /// trichotomy (and `Indeterminate` never collapses to a boolean).
    ///
    /// This is the device's cryptographically-bound assertion, surfaced — not an
    /// independent re-derivation of region membership.
    pub fn location_verdict(&self) -> Option<SignedLocationVerdict> {
        self.location_verdict
    }

    /// The **bound queried region** the [`location_verdict`](Self::location_verdict)
    /// answers about (, semantic-binding v3), or `None` when the proof carries
    /// no bound query — a v2/v1 proof, a background proof, or a city query. A
    /// consumer compares this to [`query_region_ref`] of a region R it cares about;
    /// on equality the signed verdict answers `within(R)` directly. Set only when
    /// the proof verified under v3 with a well-formed, answered query.
    pub fn query_region(&self) -> Option<&QueryRegion> {
        self.query_region.as_ref()
    }

    /// The **licence the proof commits to** (semantic-binding v4): the canonical
    /// lowercase hyphenated UUID the SDK was activated for, or `None` when the
    /// proof commits to none (a v1-v3 proof) or the binding did not pass. Set only
    /// when the proof verified under v4, so a value here was signed. A consumer
    /// compares it **byte for byte** with the licence it decides under, and must
    /// not normalise either side.
    pub fn committed_license(&self) -> Option<&str> {
        self.committed_license.as_deref()
    }

    /// Whether the claimed region discloses the device's position: `Snapped` (a
    /// city, disc or box built on the SDK 4.0.0 grid, with the grid level for a
    /// disc), `Legacy` (centred on the device, from an earlier SDK) or
    /// `NotApplicable` (any other region, or none). Set by every [`verify`]. It
    /// describes the claim's bytes, not its authenticity: read it together with
    /// [`Report::is_semantically_bound`].
    pub fn claim_privacy(&self) -> Option<crate::claim_privacy::ClaimPrivacy> {
        self.claim_privacy
    }

    /// The proof's **signed** spoofing verdict tier (VERIFIED / PLAUSIBLE /
    /// SUSPICIOUS / NOT_PROVABLE), or `None` when it is not trustworthy: the
    /// `semantic-binding` check did not pass (unbound, tampered, or a v1
    /// city/earth proof), or the verdict is UNSPECIFIED. Unlike the proof's raw
    /// `spoofing_verdict()` accessor, a value here was verified as signed.
    ///
    /// Gate on this, not on `is_valid()` alone: a disc answer can be VERIFIED or
    /// PLAUSIBLE, and both verify. [`VerifyOptions::require_verdict`] enforces it.
    pub fn spoofing_verdict(&self) -> Option<LocationProofVerdict> {
        self.spoofing_verdict
    }
}

/// Inputs to [`verify`]. The hardware key and its provenance are resolved by
/// the caller (from the proof's certificate chain or an explicit flag).
///
/// `Copy` so a caller that runs the attestation layer can derive a variant with
/// `require_attestation` cleared for its internal core [`verify`] call
/// (`VerifyOptions { require_attestation: false, ..*opts }`) and re-apply the
/// requirement once, after the real attestation checks (see).
#[derive(Clone, Copy)]
pub struct VerifyOptions<'a> {
    pub now_ms: i64,
    pub max_age_s: i64,
    pub hardware_pubkey: Option<&'a P256VerifyingKey>,
    pub hw_key_source: &'a str,
    pub expect_region: Option<&'a str>,
    /// Positive region-**type** assertion (issue). When set, the
    /// `region-type` check requires the claimed region to be of this oneof type
    /// — one of `earth` / `country` / `subdivision` / `city` / `ellipse` / `h3`
    /// / `bbox` — and FAILs otherwise (including when the proof carries no
    /// region). This is the positive counterpart to [`Self::expect_region`],
    /// which after the fix can only *reject* an identifier-less region; it
    /// lets an operator affirmatively accept a geometric or earth-region proof.
    pub expect_region_type: Option<&'a str>,
    /// Positive region-**containment** assertion (issue): `(lat, lon)` in
    /// degrees that the claimed region must contain. This is what makes a
    /// *geometric* proof positively assertable rather than only rejectable —
    /// `--expect-region` matches by name and can't evaluate a geometric region.
    /// Adds a `region-contains` check: `Pass` iff the claimed region contains the
    /// point, `Fail` otherwise (including a named country/subdivision region,
    /// which carries no embedded geometry — use `--expect-region` for those).
    /// Supported geometrically: `earth`, `city` (disc), `ellipse`, `bbox`, and
    /// `h3` under the `h3` feature (an h3 region FAILs closed without it), and
    /// the S2 `cellset` and `voxelset`.
    /// `None` ⇒ the check is not added.
    pub expect_region_contains: Option<(f64, f64)>,
    /// Height for [`Self::expect_region_contains`], in metres of WGS84
    /// ellipsoidal height. Evaluated only for an S2 `voxelset`, which FAILs
    /// without it; ignored for every other region type.
    pub expect_region_contains_height_m: Option<f64>,
    /// Per-login session nonce the relying party issued, checked against the
    /// proof's `sessionBinding` stage. `None` ⇒ the binding is NOT-CHECKED
    /// unless `require_session_binding` is set (then absent/unsupplied ⇒ FAIL).
    pub session_nonce: Option<&'a [u8]>,
    /// Require the per-login session binding (fail-closed). When `true`, the
    /// `session-binding` check FAILs — rather than reporting NOT-CHECKED — if the
    /// proof carries no matching commitment (no nonce supplied, or no
    /// `sessionBinding` stage). Off by default (back-compat). Use it when
    /// verifying a stored/relayed proof you require to be session-bound.
    pub require_session_binding: bool,
    /// Transition flag for the schema-v2 mandatory flip. When `false` (the
    /// default posture), the verifier is back-compat: `semantic-binding` (and,
    /// in envelope modes, `replay-binding`) report NOT-CHECKED when the signed
    /// binding material is absent. When `true`, that material becomes
    /// **mandatory** — an absent `semanticFields` stage (or absent envelope
    /// replay-control) FAILs the proof. This is the proof-side equivalent of
    /// requiring schema-v2; arm it in lockstep with the backend's schema-v2
    /// ingest gate. Instantly reversible: set back to `false`.
    pub require_schema_v2: bool,
    /// Require hardware attestation to have **affirmatively verified**.
    /// When `true`, an `attestation-required` check FAILs unless
    /// [`Report::is_attested`] holds — i.e. unless the App Attest (iOS) or the
    /// key-attestation chain (Android) passed. This closes the amplifier where an
    /// attacker strips attestation evidence so the check reports NOT-CHECKED (which
    /// [`Report::is_valid`] ignores) and the proof still passes. Off by default
    /// (back-compat).
    ///
    /// Enforced on **every** entry point, so it can never be silently ignored: a
    /// bare [`verify`] applies it directly (core records no passing attestation,
    /// so it FAILs — [`verify`] is not the attestation entry point), while
    /// [`crate::appattest_layer::verify_attested`] and the CLI clear it for their
    /// internal `verify` call and re-apply it after appending the real attestation
    /// checks. A build without the `appattest` feature cannot verify attestation,
    /// so it always FAILs there. The *bound* assertion form is required in
    /// every mode unless [`Self::allow_unbound_app_attest`] relaxes it.
    pub require_attestation: bool,
    /// Accept an iOS App Attest assertion in the legacy nonce-only form, from
    /// SDKs before 2.0.0, as WARN rather than FAIL. Off by default: the live
    /// assertion must commit to the proof's signing key. Turn it on only to
    /// verify proofs archived from those SDKs. Such a proof is not attested, and
    /// [`Self::require_attestation`] overrides this. Used by
    /// [`crate::appattest_layer::verify_attested`]; core [`verify`] ignores it.
    pub allow_unbound_app_attest: bool,
    /// Require the **signed** spoofing verdict to be at least this tier. When
    /// set, a `verdict-required` check FAILs unless `semantic-binding` passed and
    /// the bound verdict meets the tier. It fails closed on an unbound proof,
    /// because an unbound verdict could have been edited. `None` (the default)
    /// adds no check. Use [`RequiredVerdict::Verified`] to refuse a PLAUSIBLE
    /// disc answer, which otherwise verifies like a VERIFIED one.
    pub require_verdict: Option<RequiredVerdict>,
    /// Historical validation window. `None` (the default) judges the time-dependent
    /// checks at `now_ms`. When set, `freshness` and the attestation-chain check use
    /// the window instead of `now_ms`. See [`ValidationWindow`].
    pub validation_window: Option<ValidationWindow>,
    /// Require the claimed region not to disclose the device position. When
    /// `true`, a legacy (device-centred) city, disc or box claim FAILs
    /// `claim-privacy` instead of WARNing. Off by default: such a proof is still
    /// authentic. Turn it on when you promise users their position isn't
    /// disclosed.
    pub require_private_claims: bool,
    /// Require an Android proof's key-attestation chain to show a verified boot
    /// and a locked bootloader. When `true`, `root-of-trust` FAILs unless the
    /// chain's `teeEnforced` RootOfTrust says `Verified` and locked (a chain
    /// without one fails closed), and a proof with no verified Android chain
    /// FAILs too unless it is an iOS proof whose App Attest passed. Off by
    /// default: an unverified or unlocked device is reported as WARN.
    ///
    /// Run by [`crate::appattest_layer::verify_attested`] and the CLI, which
    /// clear it for their internal [`verify`] call. A bare [`verify`] cannot
    /// read the chain, so it FAILs `root-of-trust` when this is set.
    pub require_verified_boot: bool,
    /// Google's Android key-attestation revocation list. When set, `revocation`
    /// FAILs if any certificate in the proof's key-attestation chain is on it.
    /// `None`: `revocation` is NOT-CHECKED. Run, like
    /// [`Self::require_verified_boot`], by the attestation layer only; a bare
    /// [`verify`] given a list FAILs `revocation` rather than ignore it.
    pub android_revocations: Option<&'a AndroidRevocations>,
}

/// Google's Android key-attestation revocation list
/// (`https://android.googleapis.com/attestation/status`): certificate serials
/// as lowercase hex without leading zeros, each with its status (`REVOKED`,
/// `SUSPENDED`). Every listed serial is refused, whatever its status. The
/// verifier does not fetch the list: the caller does, and owns caching it and
/// failing closed when the fetch fails.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AndroidRevocations {
    entries: std::collections::BTreeMap<String, String>,
}

impl AndroidRevocations {
    /// A list from `(serial hex, status)` pairs. A serial must be non-empty hex;
    /// case and leading zeros don't matter.
    pub fn from_entries<S: AsRef<str>, T: Into<String>>(
        entries: impl IntoIterator<Item = (S, T)>,
    ) -> Result<Self, String> {
        let mut out = std::collections::BTreeMap::new();
        for (serial, status) in entries {
            let s = serial.as_ref();
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("revocation list: serial {s:?} is not hex"));
            }
            out.insert(normalize_serial_hex(s), status.into());
        }
        Ok(Self { entries: out })
    }

    /// Parse the JSON Google serves: `{"entries": {"<serial hex>": {"status":
    /// "REVOKED", ...}, ...}}`. Anything else is an error, so a truncated or
    /// wrong document is never taken for an empty list.
    #[cfg(feature = "appattest")]
    pub fn from_google_json(json: &str) -> Result<Self, String> {
        let v: serde_json::Value =
            serde_json::from_str(json).map_err(|e| format!("revocation list is not JSON: {e}"))?;
        let entries = v
            .get("entries")
            .and_then(|e| e.as_object())
            .ok_or("revocation list has no \"entries\" object")?;
        let mut pairs = Vec::with_capacity(entries.len());
        for (serial, e) in entries {
            let status = e
                .get("status")
                .and_then(|s| s.as_str())
                .ok_or_else(|| format!("revocation list: entry {serial:?} has no status"))?;
            pairs.push((serial.as_str(), status.to_string()));
        }
        Self::from_entries(pairs)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The status of a serial (hex, any case, leading zeros allowed), if listed.
    pub fn status(&self, serial_hex: &str) -> Option<&str> {
        self.entries.get(&normalize_serial_hex(serial_hex)).map(String::as_str)
    }

    /// The serials as big-endian bytes, the form the attestation crate compares.
    pub fn serial_bytes(&self) -> Vec<Vec<u8>> {
        self.entries
            .keys()
            .map(|h| {
                let padded = if h.len() % 2 == 1 { format!("0{h}") } else { h.clone() };
                (0..padded.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&padded[i..i + 2], 16).expect("validated hex"))
                    .collect()
            })
            .collect()
    }
}

fn normalize_serial_hex(s: &str) -> String {
    let t = s.trim_start_matches('0').to_ascii_lowercase();
    if t.is_empty() { "0".into() } else { t }
}

/// The interval in which a proof is known to have been signed, established from
/// evidence outside the proof: for example the time a server issued the proof's
/// upload nonce (lower bound) and a trusted timestamp over the stored proof (upper
/// bound). Both bounds are Unix milliseconds.
///
/// It lets an old proof be verified as of when it was made. Certificates in a
/// hardware attestation chain can be valid for only days, so judging an archived
/// proof at the current time fails it for reasons unrelated to its authenticity.
///
/// With a window set, the signed proof time must fall inside the window (with the
/// usual clock-skew tolerance), and every certificate in the attestation chain must
/// be valid at both bounds. A certificate's validity period is a single interval,
/// so a certificate valid at both bounds was valid throughout the window, including
/// at the moment the proof was signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidationWindow {
    /// Earliest time the proof can have been signed, Unix milliseconds.
    pub not_before_ms: i64,
    /// Latest time the proof can have been signed, Unix milliseconds.
    pub not_after_ms: i64,
}

impl ValidationWindow {
    /// A window from `not_before_ms` to `not_after_ms`. Returns `None` when the
    /// bounds are reversed.
    pub fn new(not_before_ms: i64, not_after_ms: i64) -> Option<Self> {
        (not_before_ms <= not_after_ms).then_some(Self { not_before_ms, not_after_ms })
    }
}

/// Verify a decoded [`LocationProof`] and return a structured [`Report`].
pub fn verify(proof: &LocationProof, opts: &VerifyOptions) -> Report {
    let mut r = Report::new();

    // -- freshness --
    // Judge freshness against the SIGNED stage timestamp, not the proof-level
    // `timestamp_ms`, which is unbound and freely editable. Prefer the
    // `proofAssembly` stage BY NAME (the authenticated proof time) — the stage set
    // is variable (optional uploadChallenge / semanticFields stages), so never key
    // on position; fall back to the last stage, then the unbound field (the proof
    // is already failing if it has no stages at all).
    let signed_ts = signed_stage_time(proof);
    let ref_ts = signed_ts.unwrap_or(proof.timestamp_ms);
    let age_s = opts.now_ms.saturating_sub(ref_ts) / 1000;
    const FUTURE_SKEW_S: i64 = 60;
    if let Some(w) = opts.validation_window {
        // Historical mode: the signed time must lie inside the window established
        // from outside evidence, within the same skew as live mode. `max_age_s` and
        // `now_ms` do not apply: the window, not the wall clock, says when the proof
        // can have been made.
        let skew_ms = FUTURE_SKEW_S * 1000;
        let span = format!("[{}, {}]", w.not_before_ms, w.not_after_ms);
        if w.not_before_ms > w.not_after_ms {
            r.add("freshness", Status::Fail, format!("validation window {span} is reversed"));
        } else if ref_ts < w.not_before_ms.saturating_sub(skew_ms) {
            r.add("freshness", Status::Fail, format!(
                "signed timestamp {ref_ts} is {} s before the validation window {span}",
                (w.not_before_ms - ref_ts) / 1000));
        } else if ref_ts > w.not_after_ms.saturating_add(skew_ms) {
            r.add("freshness", Status::Fail, format!(
                "signed timestamp {ref_ts} is {} s after the validation window {span}",
                (ref_ts - w.not_after_ms) / 1000));
        } else {
            r.add("freshness", Status::Pass, format!(
                "signed timestamp {ref_ts} is inside the validation window {span} ({FUTURE_SKEW_S} s skew)"));
        }
    } else if age_s < -FUTURE_SKEW_S {
        r.add("freshness", Status::Fail,
            format!("signed timestamp is {} s in the future (beyond {FUTURE_SKEW_S} s skew)", -age_s));
    } else if age_s < 0 {
        r.add("freshness", Status::Warn,
            format!("signed timestamp is {} s in the future (within {FUTURE_SKEW_S} s skew)", -age_s));
    } else if age_s > opts.max_age_s {
        r.add("freshness", Status::Fail, format!("stale: {age_s} s old (limit {} s)", opts.max_age_s));
    } else {
        r.add("freshness", Status::Pass, format!("{age_s} s old (limit {} s)", opts.max_age_s));
    }
    // The proof-level `timestamp_ms` is covered by no stage signature. The
    // freshness verdict above already ignores it; surface any disagreement with
    // the signed stage time as a WARN, because a mismatch can mean the field was
    // edited. Field 2 does sign it: once `device-attestation-sig` passes,
    // `Report::settle_timestamp_binding` restates this line.
    if let Some(sts) = signed_ts {
        let drift_ms = sts.saturating_sub(proof.timestamp_ms).unsigned_abs();
        if drift_ms > 1000 {
            r.add("timestamp-binding", Status::Warn, format!(
                "unbound proof-level timestamp_ms disagrees with the signed stage time by \
                 {drift_ms} ms; freshness uses the signed time"));
        }
    }

    // -- nullifier presence (replay token) --
    // Presence only: this asserts a replay token *exists*, not that it is unique
    // across proofs. Authoritative cross-proof uniqueness is enforced server-side
    // at ingest, which is where the cross-proof state lives — a stateless
    // verifier cannot guarantee it. See `--nullifier-store` for a best-effort,
    // single-process local check.
    let nullifier_ok = !proof.nullifier.is_empty() && proof.nullifier.iter().any(|&b| b != 0);
    if nullifier_ok {
        r.add(
            "nullifier",
            Status::Pass,
            format!("replay token present ({} bytes); uniqueness enforced server-side, not here", proof.nullifier.len()),
        );
    } else {
        r.add("nullifier", Status::Fail, "empty or all-zero".to_string());
    }

    // -- stage attestation chain --
    let stages = &proof.stage_attestations;
    if stages.is_empty() {
        r.add("stage-chain", Status::Fail, "no stage attestations; proof carries no authenticity chain");
    } else {
        // linkage (structural)
        match check_linkage(stages) {
            Ok(()) => r.add("stage-chain", Status::Pass, format!("{} stages, hash linkage intact", stages.len())),
            Err(e) => r.add("stage-chain", Status::Fail, e),
        }

        // signatures (cryptographic) — needs key + platform encoding
        match (opts.hardware_pubkey, SigEncoding::for_platform(&proof.platform)) {
            (Some(vk), Ok(enc)) => match check_signatures(stages, vk, enc) {
                Ok(()) => r.add(
                    "stage-signatures",
                    Status::Pass,
                    format!("all {} stage signatures verify ({} key from {})",
                            stages.len(), enc_label(enc), opts.hw_key_source),
                ),
                Err(e) => r.add("stage-signatures", Status::Fail, e),
            },
            (None, _) => r.add(
                "stage-signatures",
                Status::NotChecked,
                format!("no hardware public key available ({})", opts.hw_key_source),
            ),
            (Some(_), Err(e)) => r.add("stage-signatures", Status::Fail, e.to_string()),
        }

        // proofAssembly binds every prior signature
        if stages.len() >= 2 {
            match check_assembly(stages) {
                Ok(()) => r.add("chain-assembly", Status::Pass,
                    format!("final stage binds all {} prior signatures", stages.len() - 1)),
                Err(e) => r.add("chain-assembly", Status::Fail, e),
            }
        } else {
            r.add("chain-assembly", Status::NotChecked, "single-stage chain; nothing to bind");
        }

        // visible fields bound by their own stage hashes
        r.add_field_bindings(proof, stages);
    }

    // -- region claim --
    let label = region_label(proof);
    match opts.expect_region {
        None => r.add("region-claim", Status::Pass, format!("claims {label} (level {})", proof.level)),
        Some(want) => {
            let (status, detail) = match_expected_region(proof, want, &label);
            r.add("region-claim", status, detail)
        }
    }

    // Record that the operator asked for *some* region assertion, so
    // `region_asserted()` can distinguish "asserted and held" from the
    // informational `region-claim` Pass emitted when nothing was expected.
    r.region_expectation = opts.expect_region.is_some()
        || opts.expect_region_type.is_some()
        || opts.expect_region_contains.is_some();

    // -- region type (positive assertion; issue) --
    // The counterpart to --expect-region: assert the claimed region is OF a
    // given oneof type. Lets an operator affirmatively accept a geometric or
    // earth-region proof, which --expect-region alone can only reject.
    if let Some(want_ty) = opts.expect_region_type {
        match region_type_tag(proof) {
            Some(t) if t.eq_ignore_ascii_case(want_ty) => {
                r.add("region-type", Status::Pass, format!("claimed region is of type {t}"))
            }
            Some(t) => r.add(
                "region-type",
                Status::Fail,
                format!("claimed region type {t:?}, expected {want_ty:?}"),
            ),
            None => r.add(
                "region-type",
                Status::Fail,
                format!("expected region type {want_ty:?} but the proof carries no region"),
            ),
        }
    }

    // -- region contains (positive geometric assertion; issue) --
    // Assert the claimed region CONTAINS a given point. This is what makes a
    // geometric proof positively assertable — `--expect-region` matches by name
    // and can only reject an identifier-less region. Unevaluable regions (named
    // country/subdivision with no embedded geometry; h3 without the `h3` feature)
    // FAIL, per's rule that an expectation which cannot be evaluated is not
    // satisfied.
    if let Some((lat, lon)) = opts.expect_region_contains {
        let (status, detail) = region_contains(proof, lat, lon, opts.expect_region_contains_height_m);
        r.add("region-contains", status, detail);
    }

    // -- explicit NOT-CHECKED caveats (fail loud, never imply more than we did) --
    // Under `appattest` the layer pushes a real Pass/Fail for both of these, so
    // the placeholders are emitted only on the default build — a library consumer
    // building `appattest` never sees the stale NOT-CHECKED lines.
    #[cfg(not(feature = "appattest"))]
    r.add("attestation-root", Status::NotChecked,
        "hardware key trusted as carried; chain to Google/Apple attestation root not validated on a default build (build --features appattest)");
    #[cfg(not(feature = "appattest"))]
    r.add("device-attestation-sig", Status::NotChecked,
        "DeviceAttestation.signature not verified in the default build (build --features appattest to verify field 2)");
    r.add_semantic_binding(proof, opts.require_schema_v2);
    r.add_uncertainty_binding(proof);
    r.add_cell_set_shape(proof);
    r.add_claim_privacy(proof, opts.require_private_claims);
    r.add_spoofing_verdict(proof, opts.require_verdict);
    // Per-login session binding — checked against the nonce the relying party
    // supplies. NOT-CHECKED (the default) when no nonce is given; when
    // `require_session_binding` is set, an unsupplied/absent binding FAILs. See
    // `session`.
    r.checks.push(crate::session::check_session_binding(
        proof,
        opts.session_nonce,
        opts.require_session_binding,
    ));
    // Caller metadata, phase B: a proof that lists its committed content (field
    // 19) gets a `caller-manifest` line. Nothing for a proof without it.
    let manifest_lines = crate::caller_metadata::caller_manifest_checks(proof);
    if manifest_lines.first().is_some_and(|c| c.status == Status::Pass) {
        r.caller_manifest = proof.caller_manifest.clone();
    }
    r.checks.extend(manifest_lines);
    match &proof.zk_proof {
        Some(zk) if zk.backend == crate::navigate::ZkBackend::Placeholder as i32 =>
            r.add("zk-proof", Status::NotChecked, "backend is PLACEHOLDER; ZK layer contributes no assurance"),
        Some(zk) => r.add("zk-proof", Status::NotChecked,
            format!("backend {} not verified (no circuit verifier bundled in v1)", zk.backend)),
        None => r.add("zk-proof", Status::NotChecked, "no ZK proof present"),
    }

    // Fail-closed attestation requirement. Enforced here so a bare
    // `verify()` cannot silently ignore `require_attestation` on any build: core
    // never records a passing `app-attest`/`attestation-root`, so `is_attested()`
    // is false and this FAILs. Callers that DO run the attestation layer
    // (verify_attested_cached / the CLI) clear this flag for their internal
    // `verify()` call and re-apply `require_attestation_check` after appending the
    // real attestation checks, so the requirement is evaluated exactly once,
    // against the true attestation result.
    if opts.require_attestation {
        let c = require_attestation_check(&r);
        r.checks.push(c);
    }
    // Same rule for the root-of-trust options: only the attestation layer reads
    // the chain, and it clears these for this call. Here they cannot be met, so
    // they FAIL rather than be ignored.
    if opts.require_verified_boot {
        r.add("root-of-trust", Status::Fail,
            "verified boot is required, but bare verify() does not read the key-attestation chain: \
             use appattest_layer::verify_attested, or the CLI built with the appattest feature");
    }
    if opts.android_revocations.is_some() {
        r.add("revocation", Status::Fail,
            "a revocation list was given, but bare verify() does not read the key-attestation chain: \
             use appattest_layer::verify_attested, or the CLI built with the appattest feature");
    }

    r
}

/// The `attestation-required` check: `Pass` iff [`Report::is_attested`]
/// holds — a hardware attestation (iOS App Attest or the Android key-attestation
/// chain) affirmatively verified — else `Fail`. Platform-correct: it does not
/// demand that *every* attestation line passed (iOS leaves `attestation-root`
/// NOT-CHECKED, Android leaves `app-attest` NOT-CHECKED), only that one did.
/// Applied by the terminal assembler (core [`verify`] for a bare call, or
/// [`crate::appattest_layer::verify_attested_cached`] / the CLI after they append
/// the real attestation checks). It does not yet require the *bound*
/// assertion form; that gate lands with the bound-binding rev.
pub fn require_attestation_check(report: &Report) -> Check {
    if report.is_attested() {
        Check {
            name: "attestation-required",
            status: Status::Pass,
            detail: "hardware attestation affirmatively verified".into(),
        }
    } else {
        Check {
            name: "attestation-required",
            status: Status::Fail,
            detail: "hardware attestation required (--require-attestation) but none affirmatively \
                     verified (no App Attest / key-attestation PASS — a default build cannot verify \
                     attestation; on iOS pass --app-attest-config)"
                .into(),
        }
    }
}

/// The lines a [`CryptoPolicy`](crate::sigalg::CryptoPolicy) adds to a finished
/// report. Call it last, after every layer that verifies signatures has run
/// (the attestation layer records its chain's algorithms on the report).
/// A default policy adds nothing, so output is unchanged unless a policy is set.
///
/// - `algorithm-policy` (when an algorithm policy is set): FAIL naming the
///   first algorithm the proof was verified with that the policy refuses, else
///   PASS listing them.
/// - `binding-version` (when a minimum is set): FAIL when the proof's semantic
///   binding is older than the minimum, or none matched; else PASS.
pub fn crypto_policy_checks(report: &Report, policy: &crate::sigalg::CryptoPolicy) -> Vec<Check> {
    let mut out = Vec::new();
    if !policy.algorithms.is_default() {
        let used = report.signature_algorithms();
        let names = || used.iter().map(|a| a.name()).collect::<Vec<_>>().join(", ");
        out.push(match policy.algorithms.first_refused(&used) {
            Some(a) => Check {
                name: "algorithm-policy",
                status: Status::Fail,
                detail: format!("verified with {a}, which the algorithm policy refuses (used: {})", names()),
            },
            None if used.is_empty() => Check {
                name: "algorithm-policy",
                status: Status::Pass,
                detail: "no signature was verified, so no algorithm was refused".into(),
            },
            None => Check {
                name: "algorithm-policy",
                status: Status::Pass,
                detail: format!("every algorithm used is accepted ({})", names()),
            },
        });
    }
    if let Some(min) = policy.min_binding_version {
        out.push(match report.binding_version() {
            Some(v) if v >= min => Check {
                name: "binding-version",
                status: Status::Pass,
                detail: format!("bound under octet-semantic-binding-v{v} (minimum v{min})"),
            },
            Some(v) => Check {
                name: "binding-version",
                status: Status::Fail,
                detail: format!("bound under octet-semantic-binding-v{v}, older than the minimum v{min}"),
            },
            None => Check {
                name: "binding-version",
                status: Status::Fail,
                detail: format!("no semantic binding version matched the signed semanticFields stage (minimum v{min})"),
            },
        });
    }
    out
}

/// Verify the Ed25519 transport signature over the exact serialized proof
/// bytes. This is the one check that binds the *entire* proof to the enrolled
/// device identity, so it is the strongest authenticity signal v1 offers.
pub fn verify_transport(proof_bytes: &[u8], signature: &[u8], vk: &Ed25519VerifyingKey) -> Check {
    match crypto::ed25519_verify(vk, proof_bytes, signature) {
        Ok(()) => Check {
            name: "ed25519-transport",
            status: Status::Pass,
            detail: "transport signature verifies; binds the whole proof to the enrolled device key".into(),
        },
        Err(e) => Check { name: "ed25519-transport", status: Status::Fail, detail: e.to_string() },
    }
}

impl Report {
    fn add_field_bindings(&mut self, proof: &LocationProof, stages: &[StageAttestation]) {
        let mut bound: Vec<&str> = Vec::new();
        let mut mismatches: Vec<String> = Vec::new();
        let mut unbound: Vec<&str> = Vec::new();

        let check = |name: &'static str, present: bool, field: &[u8],
                     bound: &mut Vec<&str>, mism: &mut Vec<String>, unb: &mut Vec<&str>| {
            match stage_by_name(stages, name) {
                Some(st) => {
                    if crypto::sha256(field).as_slice() == st.data_hash.as_slice() {
                        bound.push(name);
                    } else {
                        mism.push(format!("{name} field does not match its stage hash"));
                    }
                }
                // Field is present but no stage binds it: a renamed or omitted
                // binding stage must FAIL, never silently pass. Otherwise the
                // displayed value would go unverified while the proof reads valid.
                None if present => unb.push(name),
                None => {}
            }
        };

        check("commitment", !proof.position_commitment.is_empty(), &proof.position_commitment,
              &mut bound, &mut mismatches, &mut unbound);
        check("nullifier", !proof.nullifier.is_empty(), &proof.nullifier,
              &mut bound, &mut mismatches, &mut unbound);
        if let Some(zk) = &proof.zk_proof {
            check("zkProof", !zk.proof_bytes.is_empty(), &zk.proof_bytes,
                  &mut bound, &mut mismatches, &mut unbound);
        }

        if !mismatches.is_empty() {
            self.add("field-binding", Status::Fail, mismatches.join("; "));
        } else if !unbound.is_empty() {
            self.add("field-binding", Status::Fail, format!(
                "{} present but no signed stage binds {}; a renamed or omitted binding stage cannot pass",
                unbound.join(", "),
                if unbound.len() == 1 { "it" } else { "them" },
            ));
        } else if bound.is_empty() {
            self.add("field-binding", Status::NotChecked, "no commitment/nullifier/zkProof fields present to bind");
        } else {
            self.add("field-binding", Status::Pass, format!("{} bound to signed stage hashes", bound.join(", ")));
        }
    }

    /// Confirm the semantic fields — `spoofing_verdict`, `level`, device
    /// `integrity_verdict.status`, `claimed_region`, `position_commitment` — are
    /// the ones signed, by re-deriving the canonical `SEMANTIC_PREIMAGE` and
    /// checking it against the `semanticFields` stage hash. A post-sign edit of
    /// any covered field breaks the hash → FAIL. Absent stage → NOT-CHECKED (a
    /// proof predating semantic-field binding). Replaces the old `verdict-binding`
    /// placeholder.
    fn add_semantic_binding(&mut self, proof: &LocationProof, require_schema_v2: bool) {
        const NAME: &str = "semantic-binding";
        match stage_by_name(&proof.stage_attestations, SEMANTIC_FIELDS_STAGE) {
            // Absent: back-compat NOT-CHECKED, unless the schema-v2 flip is armed —
            // then the binding is mandatory and a proof that predates it FAILs.
            None if require_schema_v2 => self.add(NAME, Status::Fail,
                "no semanticFields stage, but schema-v2 binding is required (require_schema_v2): the spoofing_verdict / region / level / integrity / commitment are unbound"),
            None => self.add(NAME, Status::NotChecked,
                "no semanticFields stage; spoofing_verdict / region / level / integrity / commitment not bound (proof predates semantic-field binding)"),
            // v4 (octet-semantic-binding-v4) — tried first. The v3 body unchanged
            // PLUS the committed licence, so a match binds everything v3 does and,
            // additionally, the licence the SDK was activated for. v4 always
            // carries a canonical licence id: an empty or non-canonical one FAILs
            // even though it hashed, so there is no second way to say "none".
            Some(st) if crypto::sha256(&semantic_preimage_v4(proof)).as_slice() == st.data_hash.as_slice() => {
                self.binding_version = Some(4);
                if !license_id_canonical(&proof.committed_license_id) {
                    self.add(NAME, Status::Fail,
                        "bound under v4, but committed_license_id is not a canonical lowercase hyphenated UUID (36 bytes)")
                } else {
                    self.location_verdict = signed_verdict(proof.location_verdict);
                    self.committed_license = Some(proof.committed_license_id.clone());
                    self.add(NAME, Status::Pass,
                        "spoofing_verdict / region (incl. geometry) / level / integrity / commitment / \
                         location_verdict / queried region / committed licence bound to the signed \
                         semanticFields stage (octet-semantic-binding-v4)");
                    self.add_query_region_v3(proof);
                }
            }
            // A committed licence on a proof that verifies only under v1-v3 was
            // never signed (those preimages have no licence): it was injected after
            // the fact. FAIL outright, so a consumer can't see an unsigned licence
            // beside a PASS. Mirrors the unsigned query_region rule below.
            Some(st) if !proof.committed_license_id.is_empty()
                && [semantic_preimage_v3(proof), semantic_preimage_v2(proof), semantic_preimage(proof)]
                    .iter()
                    .any(|pre| crypto::sha256(pre).as_slice() == st.data_hash.as_slice()) =>
                self.add(NAME, Status::Fail,
                    "committed_license_id is present but the proof is bound only under v1-v3 (they do not sign a licence) — the licence was not signed"),
            // v3 (octet-semantic-binding-v3,). The v2 body
            // unchanged PLUS the queried region Q, so a match binds everything v2
            // does and, additionally, the region the verdict answers about. Surfaces
            // the verdict and (when the query is well-formed and answered) Q.
            Some(st) if crypto::sha256(&semantic_preimage_v3(proof)).as_slice() == st.data_hash.as_slice() => {
                self.binding_version = Some(3);
                self.location_verdict = signed_verdict(proof.location_verdict);
                self.add(NAME, Status::Pass,
                    "spoofing_verdict / region (incl. geometry) / level / integrity / commitment / \
                     location_verdict / queried region bound to the signed semanticFields stage \
                     (octet-semantic-binding-v3)");
                self.add_query_region_v3(proof);
            }
            // v2 (octet-semantic-binding-v2,) — tried after v4/v3. Binds the
            // city/earth geometry AND the inside/outside verdict that v1 omits, so
            // a match here is FULLY bound and surfaces the signed verdict.
            Some(st) if crypto::sha256(&semantic_preimage_v2(proof)).as_slice() == st.data_hash.as_slice() => {
                self.binding_version = Some(2);
                // A query_region on a proof that verifies only under v2 was never
                // signed (v2 has no Q in its preimage) — it was injected after the
                // fact. FAIL outright rather than silently dropping it, so a
                // consumer that reads Q off the wire can't see an unsigned region
                // beside a PASS (, matches the SDK's on-device rule).
                if proof.query_region.is_some() {
                    self.add(NAME, Status::Fail,
                        "query_region is present but the proof is bound only under v2 (v2 does not sign a queried region) — the query region was not signed")
                } else {
                    self.location_verdict = signed_verdict(proof.location_verdict);
                    self.add(NAME, Status::Pass,
                        "spoofing_verdict / region (incl. geometry) / level / integrity / commitment / \
                         location_verdict bound to the signed semanticFields stage (octet-semantic-binding-v2)")
                }
            }
            // v1 — still accepted during the cutover. A city/earth region binds
            // only its *identity*, not its geometry (city centre/radius, earth
            // max_altitude). Report those as Warn with an honest detail so
            // `is_semantically_bound()` returns false and a consumer that trusts
            // the coordinates fails closed. Everything else —
            // country/subdivision (identity IS the region) and the geometric
            // digests ellipse/h3/bbox (every scalar folded) — is fully bound.
            Some(st) if crypto::sha256(&semantic_preimage(proof)).as_slice() == st.data_hash.as_slice() => {
                self.binding_version = Some(1);
                if proof.query_region.is_some() {
                    // Same rule as v2: an unsigned query region injected onto a v1
                    // proof must FAIL, not pass unnoticed.
                    self.add(NAME, Status::Fail,
                        "query_region is present but the proof is bound only under v1 (v1 does not sign a queried region) — the query region was not signed")
                } else if region_geometry_bound_v1(proof) {
                    self.add(NAME, Status::Pass,
                        "spoofing_verdict / region / level / integrity / commitment bound to the signed semanticFields stage")
                } else {
                    self.add(NAME, Status::Warn,
                        "spoofing_verdict / region identity / level / integrity / commitment bound, \
                         but region GEOMETRY is NOT covered by preimage v1 (city centre/radius, earth \
                         max_altitude) — not semantically bound; pending octet-semantic-binding-v2")
                }
            }
            Some(_) => self.add(NAME, Status::Fail,
                "semantic fields do not match the signed semanticFields stage (verdict / region / level / integrity / commitment / location_verdict tampered)"),
        }
    }

    /// Classify the claimed region and the uncertainty's `nominal_region` (field
    /// 20) for position disclosure, and add a `claim-privacy` line when either is
    /// present in a classifiable form: PASS when nothing discloses the position,
    /// WARN when the claim is centred on the device or field 20 carries a centre
    /// or a non-ellipse shape (FAIL with `require_private_claims`).
    ///
    /// From SDK 4.0.0 field 20 is a centre-less ellipse. A proof bound under
    /// semantic-binding v4 comes only from such an SDK, so on it a field 20 with
    /// a centre or another shape FAILs outright. That also closes the binding's
    /// ambiguity, which hashes an unset centre as (0, 0). Runs after
    /// `add_semantic_binding`, which sets `committed_license` on a v4 pass.
    fn add_claim_privacy(&mut self, proof: &LocationProof, require_private_claims: bool) {
        use crate::claim_privacy::{classify, nominal_region_discloses, ClaimPrivacy};
        const NAME: &str = "claim-privacy";
        let claim = classify(proof.claimed_region.as_ref());
        let field20 = proof.uncertainty.as_ref().map(|u| nominal_region_discloses(u.nominal_region.as_ref()));
        let from_v4_sdk = self.committed_license.is_some();
        let claim_discloses = claim == ClaimPrivacy::Legacy;
        let field20_discloses = field20 == Some(true);

        self.claim_privacy = Some(if field20_discloses { ClaimPrivacy::Legacy } else { claim });
        if claim == ClaimPrivacy::NotApplicable && field20.is_none() {
            return;
        }

        let mut why = Vec::new();
        match claim {
            ClaimPrivacy::Snapped { grid_level: Some(l) } => why.push(format!("disc snapped to the level-{l} grid")),
            ClaimPrivacy::Snapped { grid_level: None } => why.push("claim snapped to the grid".to_string()),
            ClaimPrivacy::Legacy => why.push("claim is centred on the device (SDK before 4.0.0)".to_string()),
            ClaimPrivacy::NotApplicable => {}
        }
        match field20 {
            Some(true) => why.push("uncertainty nominal_region (field 20) has a centre or is not an ellipse".to_string()),
            Some(false) => why.push("uncertainty nominal_region (field 20) is a centre-less ellipse".to_string()),
            None => {}
        }
        let why = why.join("; ");

        if field20_discloses && from_v4_sdk {
            self.add(NAME, Status::Fail, format!(
                "{why}: a semantic-binding v4 proof (SDK 4.0.0 or later) must carry field 20 as a centre-less ellipse"));
        } else if claim_discloses || field20_discloses {
            let status = if require_private_claims { Status::Fail } else { Status::Warn };
            self.add(NAME, status, format!("{why}: the proof discloses the device position"));
        } else {
            self.add(NAME, Status::Pass, format!("{why}: discloses at most the grid cell, not the device position"));
        }
    }

    /// A claimed S2 cell set (tag 8) or voxel set (tag 9) must be canonical:
    /// exactly its own normalisation, non-empty and within the entry cap. Its
    /// digest is signed as sent, so a non-canonical set can still match
    /// `semantic-binding`; the `cell-set` / `voxel-set` check FAILs it so one
    /// region never has two accepted spellings. Adds nothing for other region
    /// types.
    /// `uncertainty` (field 20) against its `uncertaintyFields` stage. Nothing is
    /// reported for a proof with neither. The field without the stage, the
    /// stage without the field (stripped), more than one stage, a value with no
    /// valid preimage, or a hash mismatch all FAIL.
    fn add_uncertainty_binding(&mut self, proof: &LocationProof) {
        use crate::uncertainty::{binding_preimage, UNCERTAINTY_FIELDS_STAGE};
        const NAME: &str = "uncertainty-binding";
        let stages: Vec<&StageAttestation> =
            proof.stage_attestations.iter().filter(|s| s.stage == UNCERTAINTY_FIELDS_STAGE).collect();
        let Some(u) = &proof.uncertainty else {
            if !stages.is_empty() {
                self.add(NAME, Status::Fail,
                    "an uncertaintyFields stage is signed but the proof carries no uncertainty (field 20 stripped)");
            }
            return;
        };
        let [stage] = stages.as_slice() else {
            self.add(NAME, Status::Fail, format!(
                "uncertainty present but {} uncertaintyFields stages sign it (need exactly 1)", stages.len()));
            return;
        };
        match binding_preimage(u) {
            Err(e) => self.add(NAME, Status::Fail, format!("uncertainty is not a signable value: {e}")),
            Ok(pre) if crypto::sha256(&pre).as_slice() != stage.data_hash.as_slice() => {
                self.add(NAME, Status::Fail, "uncertainty does not match its signed uncertaintyFields stage hash")
            }
            Ok(_) => self.add(NAME, Status::Pass, format!(
                "uncertainty bound to the signed uncertaintyFields stage: {}, nominal coverage {} ppm{}",
                uncertainty_status_label(u.calibration_status),
                u.nominal_coverage_ppm,
                u.protection_failure_risk_ppm
                    .map(|r| format!(", protection failure risk ≤ {r} ppm"))
                    .unwrap_or_default(),
            )),
        }
    }

    fn add_cell_set_shape(&mut self, proof: &LocationProof) {
        use crate::navigate::proof_region::Region::{CellSet, VoxelSet};
        match proof.claimed_region.as_ref().and_then(|r| r.region.as_ref()) {
            Some(CellSet(s)) => match crate::s2::check_canonical(&s.cell_ids) {
                Ok(()) => self.add("cell-set", Status::Pass,
                    format!("claimed S2 cell set is canonical ({} cells)", s.cell_ids.len())),
                Err(why) => self.add("cell-set", Status::Fail,
                    format!("claimed S2 cell set is not canonical: {why}")),
            },
            Some(VoxelSet(s)) => match crate::s2::check_voxel_canonical(&s.voxels) {
                Ok(()) => self.add("voxel-set", Status::Pass,
                    format!("claimed S2 voxel set is canonical ({} entries)", s.voxels.len())),
                Err(why) => self.add("voxel-set", Status::Fail,
                    format!("claimed S2 voxel set is not canonical: {why}")),
            },
            _ => {}
        }
    }

    /// Record the signed spoofing verdict (only when `semantic-binding` passed),
    /// label a disc answer's tier, and enforce [`VerifyOptions::require_verdict`].
    /// Runs after [`Self::add_semantic_binding`], so the binding result and the
    /// bound query region are already known.
    ///
    /// A "disc answer" is a proof at level CONTINUOUS_AREA, or one whose bound
    /// v3 query region is an ellipse (the proof-model-v2 `proveDiscVerdict`
    /// shape, which keeps the country-level claim). Either can be signed at the
    /// PLAUSIBLE tier, so a consumer checking only `valid` would read it as
    /// VERIFIED. The `verdict-tier` line labels the tier: PASS for VERIFIED and
    /// PLAUSIBLE (a label, not a judgement: until the SDK's verdict ladder
    /// reaches VERIFIED, nearly every disc answer is PLAUSIBLE, so a WARN there
    /// would be noise), WARN for SUSPICIOUS / NOT_PROVABLE. To refuse PLAUSIBLE,
    /// use [`VerifyOptions::require_verdict`].
    fn add_spoofing_verdict(&mut self, proof: &LocationProof, require: Option<RequiredVerdict>) {
        let raw = proof.spoofing_verdict();
        self.spoofing_verdict = (self.is_semantically_bound()
            && raw != LocationProofVerdict::VerdictUnspecified)
            .then_some(raw);

        // 4 = ellipse (disc), 8 = S2 cell set: both answered from the exact position.
        let answer = match self.query_region.as_ref().map(|q| q.region_type) {
            Some(8) => Some("cell-set answer"),
            Some(4) => Some("disc answer"),
            _ if proof.level() == ProofLevel::ContinuousArea => Some("disc answer"),
            _ => None,
        };
        if let (Some(answer), Some(v)) = (answer, self.spoofing_verdict) {
            match v {
                LocationProofVerdict::Verified => self.add("verdict-tier", Status::Pass,
                    format!("{answer} signed VERIFIED")),
                LocationProofVerdict::Plausible => self.add("verdict-tier", Status::Pass,
                    format!("{answer} signed PLAUSIBLE, not VERIFIED (use --require-verdict verified \
                     to refuse it)")),
                other => self.add("verdict-tier", Status::Warn, format!(
                    "{answer} signed {}: the device did not vouch for it", spoofing_verdict_name(other))),
            }
        }

        let Some(req) = require else { return };
        match self.spoofing_verdict {
            Some(v) if req.satisfied_by(v) => self.add("verdict-required", Status::Pass,
                format!("signed spoofing_verdict {} meets the required tier ({})",
                        spoofing_verdict_name(v), req.label())),
            Some(v) => self.add("verdict-required", Status::Fail,
                format!("signed spoofing_verdict {} is below the required tier ({})",
                        spoofing_verdict_name(v), req.label())),
            None if self.is_semantically_bound() => self.add("verdict-required", Status::Fail,
                format!("spoofing_verdict is VERDICT_UNSPECIFIED; required tier is {}", req.label())),
            None => self.add("verdict-required", Status::Fail,
                format!("required tier is {} but the spoofing_verdict is not semantically bound \
                         (semantic-binding did not pass), so it cannot be trusted", req.label())),
        }
    }

    /// Validate and expose the bound queried region of a proof that verified under
    /// **v3**. Called only from the v3 branch, where `self.location_verdict`
    /// is already set. Adds a `query-region` check and, on success, exposes Q:
    ///
    /// - no bound query (field 18 absent) → `Pass` ("no bound query region"): a
    ///   valid background proof or a city query. Q's absence is inside the signed
    ///   v3 preimage (`q_type = 0`), so it cannot be stripped to forge "unbound".
    /// - present but `region_type`/`region_id` shape invalid (incl. a present
    ///   `q_type` of 0 or 3/city) → `Fail`.
    /// - present but `location_verdict` is UNSPECIFIED → `Fail` (the one-way rule:
    ///   a bound query must carry an answer; the converse — a verdict without a
    ///   bound query — is allowed, e.g. a city query).
    /// - present, well-formed, answered → `Pass`, and Q is exposed on the report.
    fn add_query_region_v3(&mut self, proof: &LocationProof) {
        const NAME: &str = "query-region";
        match proof.query_region.as_ref() {
            None => self.add(NAME, Status::Pass,
                "no bound query region (q_type=0); verdict, if any, is not tied to a specific region"),
            Some(qr) if !query_region_id_shape_ok(qr.region_type, &qr.region_id) => self.add(
                NAME, Status::Fail,
                format!("query_region type {} / {}-byte region_id is not a supported, well-formed reference \
                         (a present query must be country/subdivision/earth/ellipse/h3/bbox/cell_set/voxel_set with a matching id)",
                        qr.region_type, qr.region_id.len())),
            // One-way presence rule: a bound query with no answer is incoherent.
            Some(_) if self.location_verdict.is_none() => self.add(NAME, Status::Fail,
                "query_region is present but location_verdict is UNSPECIFIED (a bound query must carry a signed answer)"),
            Some(qr) => {
                self.query_region = Some(QueryRegion { region_type: qr.region_type, region_id: qr.region_id.clone() });
                self.add(NAME, Status::Pass,
                    format!("bound queried region (type {}) carries a signed verdict; compare against query_region_ref(R) to read within(R)",
                            qr.region_type));
            }
        }
    }
}

// --- semantic-field binding ---

/// Domain-separation prefix for the semantic-field preimage. Raw UTF-8, no NUL;
/// version-bump if the serialization shape ever changes.
const SEMANTIC_DOMAIN: &[u8] = b"octet-semantic-binding-v1";
/// Stage whose `data_hash` is `SHA256(SEMANTIC_PREIMAGE)`.
const SEMANTIC_FIELDS_STAGE: &str = "semanticFields";

fn uncertainty_status_label(status: i32) -> &'static str {
    use crate::navigate::UncertaintyCalibrationStatus as S;
    match S::try_from(status) {
        Ok(S::UncertaintyUncalibrated) => "uncalibrated",
        Ok(S::UncertaintyNominalCalibrated) => "nominal-calibrated",
        Ok(S::UncertaintyProtectionCalibrated) => "protection-calibrated",
        _ => "unspecified",
    }
}

/// Under preimage v1, is the claimed region's **geometry** fully covered by the
/// semantic binding? True for regions whose identity *is* the region
/// (country/subdivision), the geometric digests that fold every scalar
/// (ellipse/h3/bbox), and a no-region proof. False for `city` and `earth`, whose
/// `center_lat/lon/radius_meters` / `max_altitude_meters` are absent from the v1
/// preimage — so a matching stage must not be reported as fully
/// semantically bound. Folds into the `octet-semantic-binding-v2` pass later.
fn region_geometry_bound_v1(proof: &LocationProof) -> bool {
    use crate::navigate::proof_region::Region::*;
    // Exhaustive on purpose (no wildcard), mirroring `semantic_region`: a new
    // `ProofRegion` oneof arm must compile-error here and force a decision,
    // rather than defaulting to "fully bound" (a silent fail-open).
    match proof.claimed_region.as_ref().and_then(|r| r.region.as_ref()) {
        // Identity IS the region (country/subdivision), or every geometric scalar
        // is folded into the digest (ellipse/h3/bbox), or there is no region.
        None
        | Some(Country(_))
        | Some(Subdivision(_))
        | Some(Ellipse(_))
        | Some(H3PolygonSet(_))
        | Some(BoundingBox3d(_))
        | Some(CellSet(_))
        | Some(VoxelSet(_)) => true,
        // v1 preimage omits city centre/radius and earth max_altitude.
        Some(Earth(_)) | Some(City(_)) => false,
    }
}

/// The `claimed_region` contribution to the preimage: `(oneof tag, region_id)`.
/// Named regions use their identity bytes; geometric regions use a canonical
/// 32-byte digest (a canonical form pinned in lockstep with the SDK) so the
/// verifier and both platforms re-derive byte-identically.
fn semantic_region(proof: &LocationProof) -> (u32, Vec<u8>) {
    use crate::navigate::proof_region::Region::*;
    match proof.claimed_region.as_ref().and_then(|r| r.region.as_ref()) {
        None => (0, Vec::new()),
        Some(Earth(_)) => (1, Vec::new()),
        Some(Country(c)) => (2, c.iso_code.clone().into_bytes()),
        Some(City(c)) => (3, c.name.clone().into_bytes()),
        Some(Ellipse(e)) => (4, ellipse_digest(e)),
        Some(H3PolygonSet(h)) => (5, h3_digest(h)),
        Some(BoundingBox3d(b)) => (6, bbox_digest(b)),
        Some(Subdivision(s)) => (7, s.iso_code.clone().into_bytes()),
        Some(CellSet(s)) => (8, crate::s2::cell_set_digest(&s.cell_ids).to_vec()),
        Some(VoxelSet(s)) => (9, crate::s2::voxel_set_digest(&s.voxels).to_vec()),
    }
}

/// f64 → IEEE-754 bits, big-endian (matches the SDK's `doubleToRawLongBits`/
/// `bitPattern` → u64-BE).
fn f64be(v: f64) -> [u8; 8] {
    v.to_be_bytes()
}

/// ellipse(4): `SHA256( f64be(center.lat ‖ lon ‖ semi_major_m ‖ semi_minor_m ‖ heading_deg) )`.
fn ellipse_digest(e: &crate::navigate::EllipseRegion) -> Vec<u8> {
    let (lat, lon) = e.center.as_ref().map(|c| (c.latitude, c.longitude)).unwrap_or((0.0, 0.0));
    let mut m = Vec::with_capacity(40);
    for v in [lat, lon, e.semi_major_m, e.semi_minor_m, e.heading_deg] {
        m.extend_from_slice(&f64be(v));
    }
    crypto::sha256(&m).to_vec()
}

/// h3(5): `SHA256( cell_ids sorted ascending UNSIGNED, each u64-BE )`. `cell_ids`
/// is `fixed64` → `u64`, so the natural sort is already unsigned-ascending.
fn h3_digest(h: &crate::navigate::H3PolygonSet) -> Vec<u8> {
    let mut ids = h.cell_ids.clone();
    ids.sort_unstable();
    let mut m = Vec::with_capacity(ids.len() * 8);
    for id in ids {
        m.extend_from_slice(&id.to_be_bytes());
    }
    crypto::sha256(&m).to_vec()
}

/// bbox(6): `SHA256( f64be of min_lat, max_lat, min_lon, max_lon, min_alt, max_alt )`
/// — proto field order, not grouped by min/max.
fn bbox_digest(b: &crate::navigate::BoundingBox3DRegion) -> Vec<u8> {
    let mut m = Vec::with_capacity(48);
    for v in [b.min_latitude, b.max_latitude, b.min_longitude, b.max_longitude, b.min_altitude, b.max_altitude] {
        m.extend_from_slice(&f64be(v));
    }
    crypto::sha256(&m).to_vec()
}

/// Re-derive the canonical `SEMANTIC_PREIMAGE`: domain-separated, fixed-order,
/// length-prefixed, big-endian — no protobuf re-serialization. Enum values use
/// the WIRE value (e.g. `SUBDIVISION = 6`), which is exactly what we decode.
fn semantic_preimage(proof: &LocationProof) -> Vec<u8> {
    let (region_type, region_id) = semantic_region(proof);
    let integrity_status = proof
        .device_attestation
        .as_ref()
        .and_then(|da| da.integrity_verdict.as_ref())
        .map(|iv| iv.status)
        .unwrap_or(0);

    let mut m = Vec::with_capacity(SEMANTIC_DOMAIN.len() + 24 + region_id.len() + proof.position_commitment.len());
    m.extend_from_slice(SEMANTIC_DOMAIN);
    m.extend_from_slice(&(proof.spoofing_verdict as u32).to_be_bytes());
    m.extend_from_slice(&(proof.level as u32).to_be_bytes());
    m.extend_from_slice(&(integrity_status as u32).to_be_bytes());
    m.extend_from_slice(&region_type.to_be_bytes());
    m.extend_from_slice(&(region_id.len() as u32).to_be_bytes());
    m.extend_from_slice(&region_id);
    m.extend_from_slice(&(proof.position_commitment.len() as u32).to_be_bytes());
    m.extend_from_slice(&proof.position_commitment);
    m
}

/// Domain-separation prefix for the **v2** semantic-field preimage
/// (octet-semantic-binding-v2,): binds the city/earth geometry and the
/// inside/outside verdict that v1 omits. Byte-identical across the verifier, both
/// SDK signers, and the SDK's on-device verifier (tracker).
const SEMANTIC_DOMAIN_V2: &[u8] = b"octet-semantic-binding-v2";

/// v2 region digest: identical to [`semantic_region`] except `city` folds its
/// geometry (centre + radius) and `earth` folds its altitude cap — the v1 gaps
///. All other arms already fold their full identity/geometry under v1.
fn semantic_region_v2(proof: &LocationProof) -> (u32, Vec<u8>) {
    use crate::navigate::proof_region::Region::*;
    match proof.claimed_region.as_ref().and_then(|r| r.region.as_ref()) {
        Some(City(c)) => (3, city_digest_v2(c)),
        Some(Earth(e)) => (1, f64be(e.max_altitude_meters).to_vec()),
        _ => semantic_region(proof),
    }
}

/// city(3) v2 digest: `SHA256( u32be(len(name)) ‖ name ‖ f64be(lat) ‖ f64be(lon)
/// ‖ f64be(radius_meters) )`. Length-prefixing the name keeps `(name, geometry)`
/// unambiguous.
fn city_digest_v2(c: &crate::navigate::CityRegion) -> Vec<u8> {
    let name = c.name.as_bytes();
    let mut m = Vec::with_capacity(4 + name.len() + 24);
    m.extend_from_slice(&(name.len() as u32).to_be_bytes());
    m.extend_from_slice(name);
    m.extend_from_slice(&f64be(c.center_lat));
    m.extend_from_slice(&f64be(c.center_lon));
    m.extend_from_slice(&f64be(c.radius_meters));
    crypto::sha256(&m).to_vec()
}

/// The v2 preimage **body** — everything after the domain tag:
/// `spoofing ‖ level ‖ integrity ‖ region_type ‖ len(region_id) ‖ region_id ‖
/// len(commitment) ‖ commitment ‖ location_verdict`. Shared by the v2 and v3
/// preimages so v3 is provably "v2 body + Q suffix" and the two can never drift.
fn semantic_body_v2(proof: &LocationProof) -> Vec<u8> {
    let (region_type, region_id) = semantic_region_v2(proof);
    let integrity_status = proof
        .device_attestation
        .as_ref()
        .and_then(|da| da.integrity_verdict.as_ref())
        .map(|iv| iv.status)
        .unwrap_or(0);

    let mut m = Vec::with_capacity(24 + region_id.len() + proof.position_commitment.len());
    m.extend_from_slice(&(proof.spoofing_verdict as u32).to_be_bytes());
    m.extend_from_slice(&(proof.level as u32).to_be_bytes());
    m.extend_from_slice(&(integrity_status as u32).to_be_bytes());
    m.extend_from_slice(&region_type.to_be_bytes());
    m.extend_from_slice(&(region_id.len() as u32).to_be_bytes());
    m.extend_from_slice(&region_id);
    m.extend_from_slice(&(proof.position_commitment.len() as u32).to_be_bytes());
    m.extend_from_slice(&proof.position_commitment);
    m.extend_from_slice(&(proof.location_verdict as u32).to_be_bytes());
    m
}

/// v2 preimage: [`semantic_preimage`] under the v2 domain + v2 region digest,
/// with the raw `location_verdict` enum ordinal appended last.
fn semantic_preimage_v2(proof: &LocationProof) -> Vec<u8> {
    let mut m = Vec::with_capacity(SEMANTIC_DOMAIN_V2.len() + 32);
    m.extend_from_slice(SEMANTIC_DOMAIN_V2);
    m.extend_from_slice(&semantic_body_v2(proof));
    m
}

/// Domain-separation prefix for the **v3** semantic-field preimage
/// (octet-semantic-binding-v3,): the v2 body unchanged, then the queried
/// region Q. Binding Q lets a consumer read a signed INSIDE/OUTSIDE for a specific
/// region (e.g. deciding a disc, which a country-level claim can't derive).
const SEMANTIC_DOMAIN_V3: &[u8] = b"octet-semantic-binding-v3";

/// v3 preimage: the v3 domain, the **v2 body verbatim**, then the queried region
/// as `u32be(q_type) ‖ u32be(len(q_id)) ‖ q_id`. Q is read from the proof's
/// `query_region` (field 18) exactly as the device encoded it; no bound query ⇒
/// `q_type = 0`, empty `q_id` (field 18 absent).
fn semantic_preimage_v3(proof: &LocationProof) -> Vec<u8> {
    let (q_type, q_id): (u32, &[u8]) = match proof.query_region.as_ref() {
        Some(qr) => (qr.region_type, qr.region_id.as_slice()),
        None => (0, &[]),
    };
    let mut m = Vec::with_capacity(SEMANTIC_DOMAIN_V3.len() + 32 + 8 + q_id.len());
    m.extend_from_slice(SEMANTIC_DOMAIN_V3);
    m.extend_from_slice(&semantic_body_v2(proof));
    m.extend_from_slice(&q_type.to_be_bytes());
    m.extend_from_slice(&(q_id.len() as u32).to_be_bytes());
    m.extend_from_slice(q_id);
    m
}

/// Domain-separation prefix for the **v4** semantic-field preimage
/// (octet-semantic-binding-v4): the v3 body unchanged, then the licence the SDK
/// was activated for, so a proof can't be presented under another licence.
const SEMANTIC_DOMAIN_V4: &[u8] = b"octet-semantic-binding-v4";

/// v4 preimage: the v4 domain, the **v3 preimage after its domain tag**
/// verbatim, then `u32be(len(lid)) ‖ lid` with `lid` the `committed_license_id`
/// (field 21) as UTF-8, exactly as the device encoded it. Built from the v3
/// bytes so the two can never drift.
fn semantic_preimage_v4(proof: &LocationProof) -> Vec<u8> {
    let v3 = semantic_preimage_v3(proof);
    let lid = proof.committed_license_id.as_bytes();
    let mut m = Vec::with_capacity(SEMANTIC_DOMAIN_V4.len() + v3.len() + 4 + lid.len());
    m.extend_from_slice(SEMANTIC_DOMAIN_V4);
    m.extend_from_slice(&v3[SEMANTIC_DOMAIN_V3.len()..]);
    m.extend_from_slice(&(lid.len() as u32).to_be_bytes());
    m.extend_from_slice(lid);
    m
}

/// Is `id` a canonical licence id: a lowercase hyphenated UUID, `8-4-4-4-12`
/// over `[0-9a-f]`, 36 bytes? Nothing is normalised: an uppercase or
/// unhyphenated id is not canonical, never rewritten into one.
pub fn license_id_canonical(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}

/// The canonical **query-region reference** for a region — its `ProofRegion` oneof
/// tag and the v2 `region_id` bytes — the single implementation a consumer uses to
/// recognise a proof's bound query. Returns `None` for a **city** region:
/// city has no v2 `region_id`, so it is left unbound (`q_type = 0`). This is the
/// exact digest folded into the v3 preimage's Q suffix, so a consumer that
/// compares [`Report::query_region`] to `query_region_ref(R)` can never drift from
/// the signer on the bytes (the disc float-packing in particular).
///
/// Inputs are canonical: a disc is an `ellipse(lat, lon, r, r, heading = +0.0)`,
/// `earth` folds `max_altitude_meters` (default 10000), radii/coordinates are the
/// raw f64 as stated (metres, degrees) — the caller normalises units (e.g. km→m)
/// before calling.
pub fn query_region_ref(region: &crate::navigate::ProofRegion) -> Option<QueryRegion> {
    use crate::navigate::proof_region::Region::*;
    let (region_type, region_id) = match region.region.as_ref()? {
        Earth(e) => (1, f64be(e.max_altitude_meters).to_vec()),
        Country(c) => (2, c.iso_code.clone().into_bytes()),
        City(_) => return None, // unbound: no v2 region_id for a city
        Ellipse(e) => (4, ellipse_digest(e)),
        H3PolygonSet(h) => (5, h3_digest(h)),
        BoundingBox3d(b) => (6, bbox_digest(b)),
        Subdivision(s) => (7, s.iso_code.clone().into_bytes()),
        CellSet(s) => (8, crate::s2::cell_set_digest(&s.cell_ids).to_vec()),
        VoxelSet(s) => (9, crate::s2::voxel_set_digest(&s.voxels).to_vec()),
    };
    Some(QueryRegion { region_type, region_id })
}

/// One-sided consistency of a cell-set answer with the proof's claim, given the
/// relying party's own copy of the queried set `set` (`cellset-consistency`).
///
/// The device's position is never committed, so its INSIDE / OUTSIDE cannot be
/// recomputed. But the position lies in the claimed region, so a claim wholly
/// outside the set contradicts a signed INSIDE, and a claim wholly inside it
/// contradicts a signed OUTSIDE: FAIL. Anything else, and INDETERMINATE always,
/// PASSes. The claim is compared as a disc (an ellipse's circumscribed disc,
/// radius `semi_major_m`, on the sphere of [`crate::s2::VERDICT_R_M`]) or exactly
/// as a cell set; a decision within the edge margin counts as undecided.
///
/// NOT-CHECKED when `set` is not canonical or is not the proof's bound query
/// (compare with [`query_region_ref`] first), when there is no signed verdict,
/// or when the claim has no geometry (country, subdivision, earth, city).
pub fn cell_set_consistency_check(proof: &LocationProof, report: &Report, set: &[u64]) -> Check {
    use crate::navigate::proof_region::Region;
    use crate::s2::{cap_verdict, cell_set_relation, check_canonical, xyz_from_lat_lng, CellSetVerdict, VERDICT_EDGE_MARGIN_CHORD, VERDICT_R_M};
    const NAME: &str = "cellset-consistency";
    let chk = |status, detail: String| Check { name: NAME, status, detail };
    if let Err(e) = check_canonical(set) {
        return chk(Status::NotChecked, format!("the expected cell set is not canonical: {e}"));
    }
    let bound = report.query_region().is_some_and(|q| {
        q.region_type == 8 && q.region_id == crate::s2::cell_set_digest(set)
    });
    if !bound {
        return chk(Status::NotChecked, "the expected cell set is not the proof's bound query region".into());
    }
    let Some(verdict) = report.location_verdict() else {
        return chk(Status::NotChecked, "no signed location_verdict".into());
    };
    // (claim inside the set, claim outside the set), each only when certain.
    let relation = match proof.claimed_region.as_ref().and_then(|r| r.region.as_ref()) {
        Some(Region::Ellipse(e)) => match e.center.as_ref().and_then(|c| xyz_from_lat_lng(c.latitude, c.longitude)) {
            Some(p) if e.semi_major_m.is_finite() && e.semi_major_m >= 0.0 => {
                match cap_verdict(set, p, e.semi_major_m / VERDICT_R_M) {
                    Ok(r) if r.min_margin_chord.is_some_and(|m| m <= VERDICT_EDGE_MARGIN_CHORD) => (false, false),
                    Ok(r) => (r.verdict == CellSetVerdict::Inside, r.verdict == CellSetVerdict::Outside),
                    Err(_) => (false, false),
                }
            }
            _ => return chk(Status::NotChecked, "the claimed ellipse has no usable centre or radius".into()),
        },
        Some(Region::CellSet(c)) if check_canonical(&c.cell_ids).is_ok() => cell_set_relation(&c.cell_ids, set),
        _ => return chk(Status::NotChecked,
            "the claim has no geometry to compare with the set (country, subdivision, earth or city)".into()),
    };
    match (verdict, relation) {
        (SignedLocationVerdict::Inside, (_, true)) => chk(Status::Fail,
            "signed INSIDE, but the claimed region lies wholly outside the queried cell set".into()),
        (SignedLocationVerdict::Outside, (true, _)) => chk(Status::Fail,
            "signed OUTSIDE, but the claimed region lies wholly inside the queried cell set".into()),
        _ => chk(Status::Pass, "the signed verdict is consistent with the claimed region".into()),
    }
}

/// Does a bound `query_region`'s `region_id` have the shape its `region_type`
/// implies? country = 2 bytes (ISO 3166-1 alpha-2), earth = 8 bytes
/// (f64-be altitude), ellipse/h3/bbox/cell_set/voxel_set = a 32-byte digest,
/// subdivision = a non-empty ISO 3166-2 form (`"US-NY"`). `region_type` outside
/// {1,2,4,5,6,7,8,9}
/// (notably 0 or 3/city, which must never appear as a *present* query) is invalid.
fn query_region_id_shape_ok(region_type: u32, region_id: &[u8]) -> bool {
    match region_type {
        1 => region_id.len() == 8,
        2 => region_id.len() == 2,
        4..=6 | 8 | 9 => region_id.len() == 32,
        7 => !region_id.is_empty()
            && region_id.iter().all(|b| b.is_ascii())
            && region_id.contains(&b'-'),
        _ => false,
    }
}

/// Map the proto `location_verdict` ordinal to the signed trichotomy. UNSPECIFIED
/// (0) — or any unknown value — is `None`: "no signed verdict".
fn signed_verdict(v: i32) -> Option<SignedLocationVerdict> {
    match v {
        1 => Some(SignedLocationVerdict::Inside),
        2 => Some(SignedLocationVerdict::Outside),
        3 => Some(SignedLocationVerdict::Indeterminate),
        _ => None,
    }
}

// --- stage-chain helpers (mirror the SDK's stage-chain construction) ---

/// The exact bytes a stage signs: `stage || data_hash || timestamp_be || prev`,
/// where `previous_hash` is appended only when present (the first stage signs
/// without it — not with 32 zero bytes).
///
/// The timestamp is big-endian, matching the crypto spec and both platforms.
fn stage_message(st: &StageAttestation) -> Vec<u8> {
    let mut m = Vec::with_capacity(st.stage.len() + st.data_hash.len() + 8 + 32);
    m.extend_from_slice(st.stage.as_bytes());
    m.extend_from_slice(&st.data_hash);
    m.extend_from_slice(&st.timestamp_ms.to_be_bytes());
    if let Some(prev) = &st.previous_hash {
        m.extend_from_slice(prev);
    }
    m
}

fn check_linkage(stages: &[StageAttestation]) -> Result<(), String> {
    if let Some(p) = &stages[0].previous_hash {
        if !p.is_empty() {
            return Err("first stage unexpectedly carries a previous_hash".into());
        }
    }
    for i in 0..stages.len() {
        if stages[i].data_hash.len() != 32 {
            return Err(format!(
                "stage {i} ({}) data_hash is {} bytes, expected 32",
                stages[i].stage, stages[i].data_hash.len()
            ));
        }
        if i > 0 {
            match &stages[i].previous_hash {
                None => return Err(format!("stage {i} ({}) missing previous_hash", stages[i].stage)),
                Some(p) if p.as_slice() != stages[i - 1].data_hash.as_slice() => {
                    return Err(format!(
                        "stage {i} ({}) previous_hash does not match stage {} data_hash",
                        stages[i].stage, i - 1
                    ));
                }
                _ => {}
            }
            if stages[i].timestamp_ms < stages[i - 1].timestamp_ms {
                return Err(format!("stage {i} timestamp precedes stage {}", i - 1));
            }
        }
    }
    Ok(())
}

fn check_signatures(stages: &[StageAttestation], vk: &P256VerifyingKey, enc: SigEncoding) -> Result<(), String> {
    for (i, st) in stages.iter().enumerate() {
        if st.signature.is_empty() {
            return Err(format!("stage {i} ({}) has an empty signature", st.stage));
        }
        if crypto::p256_verify(vk, &stage_message(st), &st.signature, enc).is_err() {
            return Err(format!("stage {i} ({}): ECDSA-P256 signature did not verify", st.stage));
        }
    }
    Ok(())
}

/// The final stage's `data_hash` must equal SHA-256 of every prior stage's
/// signature concatenated — this is how `proofAssembly` binds the whole chain.
fn check_assembly(stages: &[StageAttestation]) -> Result<(), String> {
    let (last, prior) = stages.split_last().unwrap();
    let mut concat = Vec::new();
    for st in prior {
        concat.extend_from_slice(&st.signature);
    }
    if crypto::sha256(&concat).as_slice() != last.data_hash.as_slice() {
        return Err(format!(
            "final stage ({}) data_hash != SHA-256(concatenated prior signatures)",
            last.stage
        ));
    }
    Ok(())
}

/// The signed proof time: the `proofAssembly` stage's timestamp, looked up by
/// name, else the last stage's.
fn signed_stage_time(proof: &LocationProof) -> Option<i64> {
    stage_by_name(&proof.stage_attestations, "proofAssembly")
        .or_else(|| proof.stage_attestations.last())
        .map(|s| s.timestamp_ms)
}

/// How far a device-signed `timestamp_ms` may precede the signed stage time
/// before `timestamp-binding` warns: the time proof assembly takes on the
/// device, with margin. Real proofs show 1 to 6 s, more on a first call that
/// generates the key or fetches a Play Integrity token over the network. The
/// bound is a sanity check, not a security one: field 2 already signs
/// `timestamp_ms`, and freshness uses the signed stage time.
pub const DEVICE_SIGNED_TIMESTAMP_LEAD_MS: i64 = 30_000;

fn stage_by_name<'a>(stages: &'a [StageAttestation], name: &str) -> Option<&'a StageAttestation> {
    stages.iter().find(|s| s.stage == name)
}

// --- region helpers ---

/// The canonical oneof-type tag of the claimed region, or `None` when the proof
/// carries no region. The seven tags match the `--expect-region-type` values.
fn region_type_tag(proof: &LocationProof) -> Option<&'static str> {
    use crate::navigate::proof_region::Region::*;
    Some(match proof.claimed_region.as_ref().and_then(|r| r.region.as_ref())? {
        Earth(_) => "earth",
        Country(_) => "country",
        Subdivision(_) => "subdivision",
        City(_) => "city",
        Ellipse(_) => "ellipse",
        H3PolygonSet(_) => "h3",
        BoundingBox3d(_) => "bbox",
        CellSet(_) => "cellset",
        VoxelSet(_) => "voxelset",
    })
}

/// The `--expect-region-type` values a caller may supply. Exposed so the CLI can
/// reject a typo with a usage error rather than a silent mismatch.
pub const REGION_TYPES: [&str; 9] =
    ["earth", "country", "subdivision", "city", "ellipse", "h3", "bbox", "cellset", "voxelset"];

/// True iff `s` names a known region type (case-insensitive).
pub fn is_known_region_type(s: &str) -> bool {
    REGION_TYPES.iter().any(|t| t.eq_ignore_ascii_case(s))
}

/// Does the proof's claimed region contain `(lat, lon)` (degrees)? Returns the
/// `region-contains` check status + detail. Geometric regions are evaluated with
/// pure spherical/planar math, with no external data:
/// - `earth` always contains (2D; a lat/lon point can't test the altitude cap);
/// - `city` is a disc (centre + radius): haversine distance ≤ radius;
/// - `ellipse` uses a local east/north projection about its centre;
/// - `bbox` is a lat/lon range (altitude not testable from a 2D point).
///
/// Regions with no embedded geometry cannot be evaluated and FAIL (per's
/// "unevaluable ⇒ not satisfied"): `country`/`subdivision` carry only an ISO code
/// (use `--expect-region`). `h3` is evaluated per cell with `h3o` under the `h3`
/// feature (see [`h3_contains`]) and FAILs closed without it. An S2 `cellset`
/// is evaluated in every build: the point's leaf cell must fall in one of the
/// cells' leaf ranges. A non-canonical cell set FAILs. An S2 `voxelset` also
/// needs the height `h` (WGS84 ellipsoidal metres) and FAILs without it; `h` is
/// not used for any other region type.
fn region_contains(proof: &LocationProof, lat: f64, lon: f64, h: Option<f64>) -> (Status, String) {
    use crate::navigate::proof_region::Region::*;
    let at = format!("({lat:.5}, {lon:.5})");
    let yn = |inside: bool, what: &str| {
        if inside {
            (Status::Pass, format!("claimed {what} contains {at}"))
        } else {
            (Status::Fail, format!("claimed {what} does not contain {at}"))
        }
    };
    match proof.claimed_region.as_ref().and_then(|r| r.region.as_ref()) {
        None => (Status::Fail, format!("proof carries no region to contain {at}")),
        Some(Earth(_)) => (Status::Pass, format!("claimed earth region contains {at}")),
        Some(City(c)) => {
            yn(haversine_m(lat, lon, c.center_lat, c.center_lon) <= c.radius_meters, "city disc")
        }
        Some(BoundingBox3d(b)) => yn(
            lat >= b.min_latitude
                && lat <= b.max_latitude
                && lon >= b.min_longitude
                && lon <= b.max_longitude,
            "bounding box",
        ),
        Some(Ellipse(e)) => match ellipse_contains(e, lat, lon) {
            Some(inside) => yn(inside, "ellipse"),
            None => (
                Status::Fail,
                "claimed ellipse is degenerate (missing centre or non-positive axis); cannot evaluate containment".into(),
            ),
        },
        Some(Country(c)) => (
            Status::Fail,
            format!("claimed country {:?} carries no geometry; use --expect-region for named regions", c.iso_code),
        ),
        Some(Subdivision(s)) => (
            Status::Fail,
            format!("claimed subdivision {:?} carries no geometry; use --expect-region for named regions", s.iso_code),
        ),
        Some(H3PolygonSet(h)) => match h3_contains(h, lat, lon) {
            Ok(inside) => yn(inside, &format!("h3 cell set ({} cells)", h.cell_ids.len())),
            Err(why) => (Status::Fail, format!("cannot evaluate h3 containment of {at}: {why}")),
        },
        Some(CellSet(s)) => match cell_set_contains(&s.cell_ids, lat, lon) {
            Ok(inside) => yn(inside, &format!("S2 cell set ({} cells)", s.cell_ids.len())),
            Err(why) => (Status::Fail, format!("cannot evaluate S2 containment of {at}: {why}")),
        },
        Some(VoxelSet(s)) => match voxel_set_contains(&s.voxels, lat, lon, h) {
            Ok(inside) => {
                let at = format!("({lat:.5}, {lon:.5}, {} m)", h.unwrap_or_default());
                let what = format!("S2 voxel set ({} entries)", s.voxels.len());
                if inside {
                    (Status::Pass, format!("claimed {what} contains {at}"))
                } else {
                    (Status::Fail, format!("claimed {what} does not contain {at}"))
                }
            }
            Err(why) => (Status::Fail, format!("cannot evaluate S2 voxel containment of {at}: {why}")),
        },
    }
}

/// Point-in-H3-region: the region is the filled union of `cell_ids`, so the
/// point is inside iff some cell `C` satisfies `latLngToCell(point, res(C)) == C`
/// at `C`'s own resolution. Mixed and compacted resolutions are therefore fine:
/// each cell index carries its own resolution, and none is assumed uniform.
///
/// Fails closed (`Err`) on an empty set, on any index that is not a valid H3 v4
/// cell, and on a non-finite point. Duplicates are harmless. A boundary point
/// belongs to exactly one H3 cell, so it is inside iff that cell is listed.
#[cfg(feature = "h3")]
fn h3_contains(h: &crate::navigate::H3PolygonSet, lat: f64, lon: f64) -> Result<bool, String> {
    use h3o::{CellIndex, LatLng};
    if h.cell_ids.is_empty() {
        return Err("the h3 cell set is empty (malformed region)".into());
    }
    let cells = h
        .cell_ids
        .iter()
        .map(|&id| CellIndex::try_from(id).map_err(|_| format!("{id:#x} is not a valid H3 cell index")))
        .collect::<Result<Vec<_>, _>>()?;
    let point = LatLng::new(lat, lon).map_err(|e| format!("invalid point: {e}"))?;
    Ok(cells.iter().any(|&c| point.to_cell(c.resolution()) == c))
}

/// Lean build: no H3 library is linked, so containment cannot be evaluated and
/// the assertion fails closed — an h3 proof is never falsely asserted.
#[cfg(not(feature = "h3"))]
fn h3_contains(_: &crate::navigate::H3PolygonSet, _: f64, _: f64) -> Result<bool, String> {
    Err("h3 point-containment needs the `h3` feature (build --features h3); \
         use --expect-region-type h3 to accept the region type alone"
        .into())
}

/// Point-in-S2-cell-set: the set must be canonical, and the point is inside iff
/// its leaf cell lies in some cell's leaf range. S2 cells are closed, so a point
/// on a shared edge goes to one deterministic side, as in the reference library.
fn cell_set_contains(ids: &[u64], lat: f64, lon: f64) -> Result<bool, String> {
    crate::s2::check_canonical(ids).map_err(|why| format!("the cell set is not canonical: {why}"))?;
    let leaf = crate::s2::leaf_from_lat_lng(lat, lon).ok_or("invalid point")?;
    Ok(crate::s2::cell_set_contains_leaf(ids, leaf))
}

/// Point-in-S2-voxel-set: the set must be canonical and a height given, and the
/// point is inside iff its leaf lies in a listed cell and the height's bin at
/// one of that cell's entries lies in the entry's `[f_min, f_max]`.
fn voxel_set_contains(vs: &[crate::navigate::S2Voxel], lat: f64, lon: f64, h: Option<f64>) -> Result<bool, String> {
    crate::s2::check_voxel_canonical(vs).map_err(|why| format!("the voxel set is not canonical: {why}"))?;
    let h = h.ok_or("a voxel set needs a height (WGS84 ellipsoidal metres) to evaluate containment")?;
    let leaf = crate::s2::leaf_from_lat_lng(lat, lon).ok_or("invalid point")?;
    crate::s2::voxel_set_contains(vs, leaf, h).ok_or_else(|| format!("height {h} m is outside ±2^25 m"))
}

/// Great-circle distance in metres (spherical earth).
fn haversine_m(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    const R_M: f64 = 6_371_000.0;
    let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
    let dlat = (lat2 - lat1).to_radians();
    let dlon = (lon2 - lon1).to_radians();
    let a = (dlat / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dlon / 2.0).sin().powi(2);
    2.0 * R_M * a.sqrt().atan2((1.0 - a).sqrt())
}

/// Point-in-ellipse via a local equirectangular projection about the centre.
/// `heading_deg` is the bearing (clockwise from north) of the semi-major axis.
/// `None` when the ellipse is degenerate (no centre, or a non-positive semi-axis).
fn ellipse_contains(e: &crate::navigate::EllipseRegion, lat: f64, lon: f64) -> Option<bool> {
    let c = e.center.as_ref()?;
    if e.semi_major_m <= 0.0 || e.semi_minor_m <= 0.0 {
        return None;
    }
    const R_M: f64 = 6_371_000.0;
    let clat = c.latitude.to_radians();
    // Local metres east/north of the centre (equirectangular; fine at ellipse scale).
    let dx = R_M * (lon - c.longitude).to_radians() * clat.cos();
    let dy = R_M * (lat - c.latitude).to_radians();
    // Project onto the major/minor axes. Bearing θ from north ⇒ the semi-major
    // unit vector is (sinθ, cosθ) in (east, north); the minor is (cosθ, −sinθ).
    let th = e.heading_deg.to_radians();
    let u = dx * th.sin() + dy * th.cos(); // along the semi-major axis
    let v = dx * th.cos() - dy * th.sin(); // along the semi-minor axis
    Some((u / e.semi_major_m).powi(2) + (v / e.semi_minor_m).powi(2) <= 1.0)
}

fn region_label(proof: &LocationProof) -> String {
    use crate::navigate::proof_region::Region::*;
    match proof.claimed_region.as_ref().and_then(|r| r.region.as_ref()) {
        None => "<no region>".into(),
        Some(Earth(_)) => "earth".into(),
        Some(Country(c)) => format!("country:{}", c.iso_code),
        Some(Subdivision(s)) => format!("subdivision:{}", s.iso_code),
        Some(City(c)) => format!("city:{}", c.name),
        Some(Ellipse(_)) => "ellipse".into(),
        Some(H3PolygonSet(_)) => "h3_polygon_set".into(),
        Some(BoundingBox3d(_)) => "bounding_box_3d".into(),
        Some(CellSet(s)) => format!("cell_set ({} cells)", s.cell_ids.len()),
        Some(VoxelSet(s)) => format!("voxel_set ({} entries)", s.voxels.len()),
    }
}

/// The typed identifier of the claimed region: `(kind, value)` where `kind` is
/// `"country"` / `"subdivision"` / `"city"`. Geometric regions (earth / ellipse
/// / h3 / bbox) and an absent region have no string identifier and return
/// `None`.
fn typed_region_id(proof: &LocationProof) -> Option<(&'static str, String)> {
    use crate::navigate::proof_region::Region::*;
    match proof.claimed_region.as_ref().and_then(|r| r.region.as_ref())? {
        Country(c) => Some(("country", c.iso_code.clone())),
        Subdivision(s) => Some(("subdivision", s.iso_code.clone())),
        City(c) => Some(("city", c.name.clone())),
        _ => None,
    }
}

/// Split an `--expect-region` value into an optional type prefix and the value:
/// `subdivision:US-CA` → `(Some("subdivision"), "US-CA")`, `US-CA` →
/// `(None, "US-CA")`. Only the three known kinds are recognised as prefixes, so
/// a value that merely contains a colon (an odd city name) is treated as bare.
fn split_region_expectation(want: &str) -> (Option<&'static str>, &str) {
    if let Some((pre, val)) = want.split_once(':') {
        for k in ["country", "subdivision", "city"] {
            if pre.eq_ignore_ascii_case(k) {
                return (Some(k), val);
            }
        }
    }
    (None, want)
}

/// Evaluate an armed `--expect-region` against the proof's claimed region,
/// returning the `region-claim` check status and detail.
///
/// SECURITY (issue): an armed expectation that cannot be evaluated is **not
/// satisfied**. A region with no string identifier (earth / ellipse / h3 / bbox)
/// or no region at all is a `Fail`, never `NotChecked` — mapping "cannot
/// evaluate" to `NotChecked` let an armed policy fail open, because
/// `is_valid()` ignores `NotChecked`. This mirrors `--session-nonce`, which
/// already fails closed on the same "nothing to check against" shape.
///
/// `want` may be typed (`country:US`, `subdivision:US-CA`, `city:San Francisco`)
/// to match type *and* value. The bare form (`US-CA`) is a back-compat alias
/// that matches a **country or subdivision** ISO code only — never a city name,
/// so a `CityRegion` named `"us-ca"` no longer satisfies `--expect-region US-CA`
/// (the untyped-namespace collision, same issue).
fn match_expected_region(proof: &LocationProof, want: &str, label: &str) -> (Status, String) {
    let Some((kind, id)) = typed_region_id(proof) else {
        return (
            Status::Fail,
            format!(
                "expected region {want:?} but proof carries a {label} region with no \
                 string identifier to match; refusing to vouch for an unchecked region claim"
            ),
        );
    };
    let (want_kind, want_val) = split_region_expectation(want);
    // An empty expected value (e.g. `--expect-region country:`) can never be a
    // meaningful assertion; refuse it rather than matching an empty identifier.
    if want_val.is_empty() {
        return (
            Status::Fail,
            format!("--expect-region {want:?} has an empty value; refusing to match"),
        );
    }
    let type_ok = match want_kind {
        // Typed: the claimed region's kind must match the requested kind.
        Some(wk) => wk == kind,
        // Bare alias: country/subdivision only — deliberately never a city.
        None => kind == "country" || kind == "subdivision",
    };
    if type_ok && id.eq_ignore_ascii_case(want_val) {
        (Status::Pass, format!("claims {label}, matches expected {want:?}"))
    } else {
        (Status::Fail, format!("claims {label}, expected {want:?}"))
    }
}

fn enc_label(enc: SigEncoding) -> &'static str {
    match enc {
        SigEncoding::Der => "DER",
        SigEncoding::Raw => "raw",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sha256;

    fn stage(name: &str, data: &[u8], ts: i64, prev: Option<Vec<u8>>, sig: Vec<u8>) -> StageAttestation {
        StageAttestation {
            stage: name.to_string(),
            timestamp_ms: ts,
            data_hash: sha256(data).to_vec(),
            signature: sig,
            previous_hash: prev,
        }
    }

    /// Authenticity must require a *passing* signature check, not merely the
    /// absence of a failure. A `NotChecked` stage-signatures line (no key) leaves
    /// the proof `is_valid()` (nothing failed) but NOT `is_authentic()` — this is
    /// the invariant the JSON `valid` field gates on.
    #[test]
    fn authenticity_requires_a_passing_signature_check() {
        // Signatures not checked (no key): valid, but not authentic.
        let mut unchecked = Report::new();
        unchecked.add("stage-chain", Status::Pass, "ok");
        unchecked.add("stage-signatures", Status::NotChecked, "no hardware key");
        assert!(unchecked.is_valid(), "nothing failed → is_valid");
        assert!(!unchecked.sigs_verified());
        assert!(!unchecked.is_authentic(), "unverified signatures are NOT authentic");

        // Signatures verified: authentic.
        let mut verified = Report::new();
        verified.add("stage-chain", Status::Pass, "ok");
        verified.add("stage-signatures", Status::Pass, "all verify");
        assert!(verified.sigs_verified());
        assert!(verified.is_authentic());

        // A failed check: neither valid nor authentic.
        let mut bad = Report::new();
        bad.add("stage-signatures", Status::Fail, "bad signature");
        assert!(!bad.is_valid());
        assert!(!bad.is_authentic());
    }

    /// `is_fresh` reflects a *passing* freshness check only (Warn ≠ fresh), and
    /// `is_attested` reflects a passing hardware-attestation check (iOS App Attest
    /// or Android attestation-root), independent of authenticity.
    #[test]
    fn is_fresh_and_is_attested_are_distinct_typed_signals() {
        let mut fresh = Report::new();
        fresh.add("freshness", Status::Pass, "ok");
        assert!(fresh.is_fresh());
        assert!(!fresh.is_attested(), "no attestation check present");

        // A Warn freshness (slightly-future within skew) is not "fresh".
        let mut warned = Report::new();
        warned.add("freshness", Status::Warn, "slightly future");
        assert!(!warned.is_fresh());

        // Attested via iOS App Attest.
        let mut ios = Report::new();
        ios.add("app-attest", Status::Pass, "chained to Apple root");
        assert!(ios.is_attested());

        // Attested via Android key-attestation chain.
        let mut android = Report::new();
        android.add("attestation-root", Status::Pass, "chained to Google root");
        assert!(android.is_attested());

        // NOT-CHECKED / Fail attestation is not "attested".
        let mut unattested = Report::new();
        unattested.add("attestation-root", Status::NotChecked, "default build");
        unattested.add("app-attest", Status::Fail, "bad");
        assert!(!unattested.is_attested());
    }

    /// The proof's verdict is read via the prost-generated typed accessor
    /// `spoofing_verdict()` returning `LocationProofVerdict` — the 5-valued
    /// spoof-detection categorical the proof actually carries (no separate
    /// YES/NO/INDETERMINATE field exists). Confirms the accessor for consumers.
    #[test]
    fn spoofing_verdict_typed_accessor_round_trips() {
        use crate::navigate::LocationProofVerdict;
        let p = LocationProof {
            spoofing_verdict: LocationProofVerdict::Verified as i32,
            ..Default::default()
        };
        assert_eq!(p.spoofing_verdict(), LocationProofVerdict::Verified);
        // An unknown/unset value decodes to the 0 variant, never silently to NO.
        let unset = LocationProof::default();
        assert_eq!(unset.spoofing_verdict(), LocationProofVerdict::VerdictUnspecified);
    }

    /// `is_semantically_bound` reflects a passing `semantic-binding` check only —
    /// so a consumer can refuse to trust the verdict/region of a proof whose
    /// fields were never bound (NOT-CHECKED) or were tampered (Fail).
    #[test]
    fn is_semantically_bound_requires_a_passing_check() {
        let mut bound = Report::new();
        bound.add("semantic-binding", Status::Pass, "bound");
        assert!(bound.is_semantically_bound());

        let mut unbound = Report::new();
        unbound.add("semantic-binding", Status::NotChecked, "predates binding");
        assert!(!unbound.is_semantically_bound());

        let mut tampered = Report::new();
        tampered.add("semantic-binding", Status::Fail, "fields tampered");
        assert!(!tampered.is_semantically_bound());
    }

    /// A correctly linked chain passes linkage; a broken link fails. This
    /// encodes *why* the chain matters: tampering with a stage breaks the
    /// `previous_hash == prior.data_hash` invariant.
    #[test]
    fn linkage_detects_tampering() {
        let s1 = stage("spoofDetection", b"a", 1, None, vec![9; 64]);
        let s2 = stage("commitment", b"b", 2, Some(s1.data_hash.clone()), vec![9; 64]);
        let s3 = stage("nullifier", b"c", 3, Some(s2.data_hash.clone()), vec![9; 64]);
        let good = vec![s1.clone(), s2.clone(), s3.clone()];
        assert!(check_linkage(&good).is_ok());

        // Re-point s3 at the wrong previous hash → linkage must reject.
        let mut bad_s3 = s3.clone();
        bad_s3.previous_hash = Some(sha256(b"not-b").to_vec());
        assert!(check_linkage(&[s1, s2, bad_s3]).is_err());
    }

    /// proofAssembly's data_hash is SHA-256 of the concatenated prior sigs.
    #[test]
    fn assembly_binds_signatures() {
        let s1 = stage("a", b"x", 1, None, vec![1, 2, 3]);
        let s2 = stage("b", b"y", 2, Some(s1.data_hash.clone()), vec![4, 5, 6]);
        // proofAssembly data = s1.sig || s2.sig
        let concat = [s1.signature.clone(), s2.signature.clone()].concat();
        let asm = stage("proofAssembly", &concat, 3, Some(s2.data_hash.clone()), vec![7; 64]);
        assert!(check_assembly(&[s1.clone(), s2.clone(), asm]).is_ok());

        // Wrong assembly data must fail.
        let bad_asm = stage("proofAssembly", b"wrong", 3, Some(s2.data_hash.clone()), vec![7; 64]);
        assert!(check_assembly(&[s1, s2, bad_asm]).is_err());
    }

    // --- full roundtrip with real ECDSA-P256 signatures ---

    use crate::navigate::{DeviceAttestation, LocationProof, ZkProofData};
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    fn signed_stage(sk: &SigningKey, name: &str, data: &[u8], ts: i64, prev: Option<Vec<u8>>) -> StageAttestation {
        let data_hash = sha256(data).to_vec();
        let mut m = Vec::new();
        m.extend_from_slice(name.as_bytes());
        m.extend_from_slice(&data_hash);
        m.extend_from_slice(&ts.to_be_bytes());
        if let Some(p) = &prev {
            m.extend_from_slice(p);
        }
        let sig: Signature = sk.sign(&m); // RFC6979 deterministic, SHA-256 prehash
        StageAttestation {
            stage: name.to_string(),
            timestamp_ms: ts,
            data_hash,
            signature: sig.to_bytes().to_vec(), // raw r||s — matches platform "ios"
            previous_hash: prev,
        }
    }

    fn status_of(r: &Report, name: &str) -> Status {
        r.checks.iter().find(|c| c.name == name).map(|c| c.status).unwrap()
    }

    /// Build a real signed proof (iOS-style raw sigs), verify it, then show that
    /// mutating a signed field is detected. This encodes *why* each check
    /// exists: tampering with the commitment breaks field-binding; tampering a
    /// stage signature breaks signature verification.
    fn build_proof(sk: &SigningKey, ts: i64) -> LocationProof {
        let commitment = vec![0xC0u8; 32];
        let nullifier = vec![0x1Au8; 32];
        let zk_bytes = vec![0x5Au8; 8];

        let s0 = signed_stage(sk, "spoofDetection", b"verdict", ts, None);
        let s1 = signed_stage(sk, "commitment", &commitment, ts, Some(s0.data_hash.clone()));
        let s2 = signed_stage(sk, "nullifier", &nullifier, ts, Some(s1.data_hash.clone()));
        let s3 = signed_stage(sk, "zkProof", &zk_bytes, ts, Some(s2.data_hash.clone()));
        let mut concat = Vec::new();
        for s in [&s0, &s1, &s2, &s3] {
            concat.extend_from_slice(&s.signature);
        }
        let asm = signed_stage(sk, "proofAssembly", &concat, ts, Some(s3.data_hash.clone()));

        LocationProof {
            id: "test-proof".into(),
            zk_proof: Some(ZkProofData { proof_bytes: zk_bytes, ..Default::default() }),
            position_commitment: commitment,
            nullifier,
            timestamp_ms: ts,
            device_attestation: Some(DeviceAttestation::default()),
            stage_attestations: vec![s0, s1, s2, s3, asm],
            platform: "ios".into(),
            ..Default::default()
        }
    }

    #[test]
    fn full_roundtrip_verifies_and_tampering_is_caught() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let vk = *sk.verifying_key();
        let ts = 1_700_000_000_000;
        let opts = |proof: &LocationProof| -> Report {
            verify(proof, &VerifyOptions {
                now_ms: ts,
                max_age_s: 300,
                hardware_pubkey: Some(&vk),
                hw_key_source: "test",
                expect_region: None, expect_region_type: None, expect_region_contains: None, expect_region_contains_height_m: None,
                session_nonce: None,
                require_session_binding: false,
                require_schema_v2: false, require_attestation: false, allow_unbound_app_attest: false, require_verdict: None, validation_window: None, require_private_claims: false, require_verified_boot: false, android_revocations: None,
            })
        };

        // Happy path: everything verifies.
        let good = build_proof(&sk, ts);
        let r = opts(&good);
        assert!(r.is_valid(), "expected valid proof");
        assert_eq!(status_of(&r, "stage-signatures"), Status::Pass);
        assert_eq!(status_of(&r, "chain-assembly"), Status::Pass);
        assert_eq!(status_of(&r, "field-binding"), Status::Pass);

        // Tamper the commitment → field-binding must fail.
        let mut t1 = build_proof(&sk, ts);
        t1.position_commitment[0] ^= 0xFF;
        let r1 = opts(&t1);
        assert!(!r1.is_valid());
        assert_eq!(status_of(&r1, "field-binding"), Status::Fail);

        // Tamper a stage signature → signature verification must fail.
        let mut t2 = build_proof(&sk, ts);
        t2.stage_attestations[1].signature[10] ^= 0xFF;
        let r2 = opts(&t2);
        assert!(!r2.is_valid());
        assert_eq!(status_of(&r2, "stage-signatures"), Status::Fail);

        // Verify with the wrong key → signatures must fail.
        let wrong = *SigningKey::from_slice(&[9u8; 32]).unwrap().verifying_key();
        let r3 = verify(&good, &VerifyOptions {
            now_ms: ts, max_age_s: 300, hardware_pubkey: Some(&wrong),
            hw_key_source: "test", expect_region: None, expect_region_type: None, expect_region_contains: None, expect_region_contains_height_m: None, session_nonce: None,
            require_session_binding: false, require_schema_v2: false, require_attestation: false, allow_unbound_app_attest: false, require_verdict: None, validation_window: None, require_private_claims: false, require_verified_boot: false, android_revocations: None,
        });
        assert!(!r3.is_valid());
        assert_eq!(status_of(&r3, "stage-signatures"), Status::Fail);
    }

    /// A field that is present but bound by no stage must FAIL, not silently
    /// pass because *other* fields happen to be bound. Renaming the `commitment`
    /// binding stage leaves `position_commitment` present and unverifiable — the
    /// verifier must refuse to vouch for it.
    /// `build_proof` plus a signed uncertaintyFields stage over `stage_value`
    /// (inserted before proofAssembly) and `field` as the uncertainty.
    fn proof_with_uncertainty(
        sk: &SigningKey,
        ts: i64,
        stage_value: Option<&crate::navigate::LocationUncertainty>,
        field: Option<crate::navigate::LocationUncertainty>,
    ) -> LocationProof {
        let mut proof = build_proof(sk, ts);
        let mut stages: Vec<StageAttestation> = proof.stage_attestations[..4].to_vec();
        if let Some(u) = stage_value {
            let pre = crate::uncertainty::binding_preimage(u).unwrap();
            let prev = stages.last().unwrap().data_hash.clone();
            stages.push(signed_stage(sk, crate::uncertainty::UNCERTAINTY_FIELDS_STAGE, &pre, ts, Some(prev)));
        }
        let concat: Vec<u8> = stages.iter().flat_map(|s| s.signature.clone()).collect();
        let prev = stages.last().unwrap().data_hash.clone();
        stages.push(signed_stage(sk, "proofAssembly", &concat, ts, Some(prev)));
        proof.stage_attestations = stages;
        proof.uncertainty = field;
        proof
    }

    fn opts_at(ts: i64) -> VerifyOptions<'static> {
        VerifyOptions {
            now_ms: ts, max_age_s: 300, hardware_pubkey: None,
            hw_key_source: "test", expect_region: None, expect_region_type: None, expect_region_contains: None, expect_region_contains_height_m: None, session_nonce: None,
            require_session_binding: false, require_schema_v2: false, require_attestation: false, allow_unbound_app_attest: false, require_verdict: None, validation_window: None, require_private_claims: false, require_verified_boot: false, android_revocations: None,
        }
    }

    #[test]
    fn uncertainty_binding() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let ts = 1_700_000_000_000;
        let u = crate::uncertainty::tests::golden();
        let has = |r: &Report| r.checks.iter().any(|c| c.name == "uncertainty-binding");
        let lines = |r: &Report| r.checks.iter().map(|c| format!("{} {:?} {}", c.name, c.status, c.detail)).collect::<Vec<_>>().join("\n");

        // Neither field nor stage: no line, still valid.
        let r = verify(&proof_with_uncertainty(&sk, ts, None, None), &opts_at(ts));
        assert!(!has(&r) && r.is_valid());

        // Bound: PASS, and the chain (now one stage longer) still verifies.
        let r = verify(&proof_with_uncertainty(&sk, ts, Some(&u), Some(u.clone())), &opts_at(ts));
        assert_eq!(status_of(&r, "uncertainty-binding"), Status::Pass, "{}", lines(&r));
        assert!(r.is_valid(), "{}", lines(&r));

        // Edited after signing.
        let mut edited = u.clone();
        edited.protection_failure_risk_ppm = Some(1);
        let r = verify(&proof_with_uncertainty(&sk, ts, Some(&u), Some(edited)), &opts_at(ts));
        assert_eq!(status_of(&r, "uncertainty-binding"), Status::Fail);
        assert!(!r.is_valid());

        // Stripped: stage signed, field gone.
        let r = verify(&proof_with_uncertainty(&sk, ts, Some(&u), None), &opts_at(ts));
        assert_eq!(status_of(&r, "uncertainty-binding"), Status::Fail);
        assert!(!r.is_valid());

        // Injected: field present, nothing signs it.
        let r = verify(&proof_with_uncertainty(&sk, ts, None, Some(u.clone())), &opts_at(ts));
        assert_eq!(status_of(&r, "uncertainty-binding"), Status::Fail);
        assert!(!r.is_valid());
    }

    /// An early highres build put LocationUncertainty at tag 18, which is
    /// query_region here. Such a proof must not decode (and so never verify),
    /// rather than have its uncertainty misread as a queried region.
    #[test]
    fn uncertainty_at_tag_18_does_not_decode() {
        use prost::Message;
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let proof = build_proof(&sk, 1_700_000_000_000);
        let mut bytes = proof.encode_to_vec();
        let u = crate::uncertainty::tests::golden().encode_to_vec();
        bytes.extend_from_slice(&[(18 << 3 | 2) as u8 | 0x80, 0x01]); // tag 18, wire type 2
        prost::encoding::encode_varint(u.len() as u64, &mut bytes);
        bytes.extend_from_slice(&u);
        assert!(LocationProof::decode(bytes.as_slice()).is_err());

        // The same value at tag 20 decodes as the uncertainty.
        let mut ok = proof.clone();
        ok.uncertainty = Some(crate::uncertainty::tests::golden());
        let back = LocationProof::decode(ok.encode_to_vec().as_slice()).unwrap();
        assert_eq!(back.uncertainty, ok.uncertainty);
    }

    #[test]
    fn present_field_with_no_binding_stage_fails() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let ts = 1_700_000_000_000;
        let mut proof = build_proof(&sk, ts);
        let idx = proof
            .stage_attestations
            .iter()
            .position(|s| s.stage == "commitment")
            .unwrap();
        proof.stage_attestations[idx].stage = "renamed".into();

        let r = verify(&proof, &VerifyOptions {
            now_ms: ts, max_age_s: 300, hardware_pubkey: None,
            hw_key_source: "test", expect_region: None, expect_region_type: None, expect_region_contains: None, expect_region_contains_height_m: None, session_nonce: None,
            require_session_binding: false, require_schema_v2: false, require_attestation: false, allow_unbound_app_attest: false, require_verdict: None, validation_window: None, require_private_claims: false, require_verified_boot: false, android_revocations: None,
        });
        // nullifier + zkProof are still bound, but the unbound commitment must
        // not be papered over.
        assert_eq!(status_of(&r, "field-binding"), Status::Fail);
        assert!(!r.is_valid());
    }

    /// Freshness must be judged on the SIGNED stage timestamp, not the unbound
    /// proof-level `timestamp_ms`. Editing the unbound field to "now" must not
    /// buy freshness for a proof whose signed stages are an hour old.
    #[test]
    fn freshness_judged_on_signed_stage_time_not_unbound_field() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let now = 1_700_000_000_000i64;
        let stale_ts = now - 3_600_000; // stages signed an hour ago
        let mut proof = build_proof(&sk, stale_ts);
        proof.timestamp_ms = now; // attacker edits the unbound field to look fresh

        let r = verify(&proof, &VerifyOptions {
            now_ms: now, max_age_s: 300, hardware_pubkey: None,
            hw_key_source: "test", expect_region: None, expect_region_type: None, expect_region_contains: None, expect_region_contains_height_m: None, session_nonce: None,
            require_session_binding: false, require_schema_v2: false, require_attestation: false, allow_unbound_app_attest: false, require_verdict: None, validation_window: None, require_private_claims: false, require_verified_boot: false, android_revocations: None,
        });
        assert_eq!(status_of(&r, "freshness"), Status::Fail, "signed time is stale");
        // The edit of the unbound field is surfaced, not ignored.
        assert_eq!(status_of(&r, "timestamp-binding"), Status::Warn);
    }

    /// Historical mode: with a validation window, freshness asks whether the signed
    /// time lies inside the window. Neither `now_ms` nor `max_age_s` applies, so a
    /// proof read years later still passes when its window covers the signing time.
    #[test]
    fn validation_window_replaces_wall_clock_freshness() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let ts = 1_700_000_000_000i64;
        let proof = build_proof(&sk, ts);
        let years_later = ts + 3 * 365 * 86_400_000;
        let freshness = |window: Option<ValidationWindow>| {
            let r = verify(&proof, &VerifyOptions {
                now_ms: years_later, max_age_s: 300, hardware_pubkey: None,
                hw_key_source: "test", expect_region: None, expect_region_type: None, expect_region_contains: None, expect_region_contains_height_m: None, session_nonce: None,
                require_session_binding: false, require_schema_v2: false, require_attestation: false, allow_unbound_app_attest: false, require_verdict: None,
                validation_window: window,
                require_private_claims: false,
                require_verified_boot: false,
                android_revocations: None,
            });
            status_of(&r, "freshness")
        };
        let w = |from: i64, to: i64| Some(ValidationWindow::new(ts + from, ts + to).unwrap());

        // No window: years later is stale.
        assert_eq!(freshness(None), Status::Fail);
        // Signed time inside the window.
        assert_eq!(freshness(w(-600_000, 6 * 3_600_000)), Status::Pass);
        // Within the 60 s skew of either bound.
        assert_eq!(freshness(w(30_000, 600_000)), Status::Pass);
        assert_eq!(freshness(w(-600_000, -30_000)), Status::Pass);
        // Beyond the skew before or after the window.
        assert_eq!(freshness(w(120_000, 600_000)), Status::Fail);
        assert_eq!(freshness(w(-600_000, -120_000)), Status::Fail);
        // `new` refuses reversed bounds, and a hand-built reversed window fails closed.
        assert!(ValidationWindow::new(ts, ts - 1).is_none());
        assert_eq!(
            freshness(Some(ValidationWindow { not_before_ms: ts + 1, not_after_ms: ts })),
            Status::Fail
        );
    }

    /// A signed timestamp far in the future is impossible for a genuine proof
    /// and must FAIL, not merely WARN — a far-future stamp is how a replayed or
    /// fabricated proof tries to stay "fresh" indefinitely.
    #[test]
    fn far_future_signed_timestamp_fails_not_warns() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let now = 1_700_000_000_000i64;
        let future_ts = now + 3_600_000; // an hour ahead, well beyond clock skew
        let proof = build_proof(&sk, future_ts);

        let r = verify(&proof, &VerifyOptions {
            now_ms: now, max_age_s: 300, hardware_pubkey: None,
            hw_key_source: "test", expect_region: None, expect_region_type: None, expect_region_contains: None, expect_region_contains_height_m: None, session_nonce: None,
            require_session_binding: false, require_schema_v2: false, require_attestation: false, allow_unbound_app_attest: false, require_verdict: None, validation_window: None, require_private_claims: false, require_verified_boot: false, android_revocations: None,
        });
        assert_eq!(status_of(&r, "freshness"), Status::Fail);
    }

    // --- semantic-field binding ---

    use crate::navigate::proof_region::Region;
    use crate::navigate::{CountryRegion, DeviceIntegrityVerdict, ProofRegion};

    /// Build a proof carrying a `semanticFields` stage whose hash matches its
    /// fields (VERIFIED / COUNTRY / `iso` / commitment / integrity status 3).
    fn proof_with_semantic_stage(verdict: i32, level: i32, iso: &str, commitment: Vec<u8>) -> LocationProof {
        let mut proof = LocationProof {
            spoofing_verdict: verdict,
            level,
            position_commitment: commitment,
            claimed_region: Some(ProofRegion {
                region: Some(Region::Country(CountryRegion { iso_code: iso.into() })),
            }),
            device_attestation: Some(DeviceAttestation {
                integrity_verdict: Some(DeviceIntegrityVerdict { status: 3, ..Default::default() }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let preimage = semantic_preimage(&proof);
        proof.stage_attestations.push(StageAttestation {
            stage: SEMANTIC_FIELDS_STAGE.to_string(),
            timestamp_ms: 1,
            data_hash: sha256(&preimage).to_vec(),
            signature: vec![],
            previous_hash: None,
        });
        proof
    }

    fn semantic_status(proof: &LocationProof) -> Status {
        let mut r = Report::new();
        r.add_semantic_binding(proof, false);
        status_of(&r, "semantic-binding")
    }

    /// The bound fields verify; editing any of them after signing breaks the
    /// hash. This is the whole C1 (SUSPICIOUS→VERIFIED) / C2 (region/level
    /// rewrite) edit-attack class flipping VALID→INVALID.
    #[test]
    fn semantic_binding_passes_then_fails_on_tamper() {
        let good = proof_with_semantic_stage(1, 2, "US", vec![0xC0; 16]); // VERIFIED, COUNTRY, US
        assert_eq!(semantic_status(&good), Status::Pass);

        let mut verdict = good.clone();
        verdict.spoofing_verdict = 3; // SUSPICIOUS → VERIFIED edit
        assert_eq!(semantic_status(&verdict), Status::Fail);

        let mut region = good.clone();
        if let Some(Region::Country(c)) = region.claimed_region.as_mut().and_then(|r| r.region.as_mut()) {
            c.iso_code = "FR".into(); // US → FR rewrite
        }
        assert_eq!(semantic_status(&region), Status::Fail);

        let mut level = good.clone();
        level.level = 3;
        assert_eq!(semantic_status(&level), Status::Fail);

        let mut commitment = good.clone();
        commitment.position_commitment[0] ^= 0xFF; // commit-A/display-B
        assert_eq!(semantic_status(&commitment), Status::Fail);
    }

    // --- signed spoofing-verdict tier: surfacing + --require-verdict ---

    fn verdict_report(proof: &LocationProof, require: Option<RequiredVerdict>) -> Report {
        let mut r = Report::new();
        r.add_semantic_binding(proof, false);
        r.add_spoofing_verdict(proof, require);
        r
    }

    fn has(r: &Report, name: &str) -> Option<Status> {
        r.checks.iter().find(|c| c.name == name).map(|c| c.status)
    }

    #[test]
    fn required_verdict_tiers_and_parse() {
        use LocationProofVerdict::*;
        let v = RequiredVerdict::Verified;
        let p = RequiredVerdict::Plausible;
        assert!(v.satisfied_by(Verified));
        assert!(!v.satisfied_by(Plausible));
        assert!(p.satisfied_by(Verified) && p.satisfied_by(Plausible));
        for bad in [VerdictUnspecified, Suspicious, NotProvable] {
            assert!(!v.satisfied_by(bad) && !p.satisfied_by(bad), "{bad:?}");
        }
        assert_eq!(RequiredVerdict::parse("VERIFIED"), Some(v));
        assert_eq!(RequiredVerdict::parse("plausible"), Some(p));
        assert_eq!(RequiredVerdict::parse("suspicious"), None);
    }

    /// A bound verdict is surfaced and enforced: VERIFIED meets `verified`;
    /// PLAUSIBLE fails `verified` and meets `plausible`; SUSPICIOUS meets neither.
    #[test]
    fn require_verdict_enforces_the_bound_tier() {
        let verified = proof_with_semantic_stage(1, 2, "GB", vec![0xC0; 16]);
        let r = verdict_report(&verified, Some(RequiredVerdict::Verified));
        assert_eq!(r.spoofing_verdict(), Some(LocationProofVerdict::Verified));
        assert_eq!(has(&r, "verdict-required"), Some(Status::Pass));

        let plausible = proof_with_semantic_stage(2, 2, "GB", vec![0xC0; 16]);
        let r = verdict_report(&plausible, Some(RequiredVerdict::Verified));
        assert_eq!(has(&r, "verdict-required"), Some(Status::Fail));
        assert!(!r.is_valid());
        let r = verdict_report(&plausible, Some(RequiredVerdict::Plausible));
        assert_eq!(has(&r, "verdict-required"), Some(Status::Pass));

        let suspicious = proof_with_semantic_stage(3, 2, "GB", vec![0xC0; 16]);
        let r = verdict_report(&suspicious, Some(RequiredVerdict::Plausible));
        assert_eq!(has(&r, "verdict-required"), Some(Status::Fail));
    }

    /// Fail closed: a verdict that is not semantically bound (no semanticFields
    /// stage, or a tampered one) is not trusted, so a requirement FAILs even
    /// when the raw field reads VERIFIED, and `spoofing_verdict()` is `None`.
    #[test]
    fn require_verdict_fails_closed_on_an_unbound_or_tampered_verdict() {
        let unbound = LocationProof { spoofing_verdict: 1, ..Default::default() };
        let r = verdict_report(&unbound, Some(RequiredVerdict::Plausible));
        assert_eq!(r.spoofing_verdict(), None);
        assert_eq!(has(&r, "verdict-required"), Some(Status::Fail));

        let mut tampered = proof_with_semantic_stage(2, 2, "GB", vec![0xC0; 16]);
        tampered.spoofing_verdict = 1; // PLAUSIBLE → VERIFIED edit
        let r = verdict_report(&tampered, Some(RequiredVerdict::Verified));
        assert_eq!(r.spoofing_verdict(), None);
        assert_eq!(has(&r, "verdict-required"), Some(Status::Fail));

        let unspecified = proof_with_semantic_stage(0, 2, "GB", vec![0xC0; 16]);
        let r = verdict_report(&unspecified, Some(RequiredVerdict::Plausible));
        assert_eq!(r.spoofing_verdict(), None);
        assert_eq!(has(&r, "verdict-required"), Some(Status::Fail));
    }

    /// No requirement ⇒ no `verdict-required` check (back-compat). A disc
    /// answer's tier is labelled: VERIFIED and PLAUSIBLE are a PASS label (not a
    /// WARN), SUSPICIOUS / NOT_PROVABLE a WARN; a country proof (not a disc
    /// answer) gets no label.
    #[test]
    fn disc_answer_tier_is_labelled_and_default_adds_no_requirement() {
        let disc = |v| proof_with_semantic_stage(v, ProofLevel::ContinuousArea as i32, "GB", vec![0xC0; 16]);
        let r = verdict_report(&disc(2), None);
        assert_eq!(has(&r, "verdict-required"), None);
        assert_eq!(has(&r, "verdict-tier"), Some(Status::Pass));
        assert!(r.checks.iter().any(|c| c.name == "verdict-tier" && c.detail.contains("PLAUSIBLE, not VERIFIED")));
        assert_eq!(r.count(Status::Warn), 0, "a PLAUSIBLE disc answer adds no WARN");

        assert_eq!(has(&verdict_report(&disc(1), None), "verdict-tier"), Some(Status::Pass));
        for bad in [3, 4] {
            let r = verdict_report(&disc(bad), None);
            assert_eq!(has(&r, "verdict-tier"), Some(Status::Warn), "verdict {bad}");
            assert!(r.is_valid(), "a WARN does not reject");
        }

        let country = proof_with_semantic_stage(2, 2, "GB", vec![0xC0; 16]);
        assert_eq!(has(&verdict_report(&country, None), "verdict-tier"), None);
    }

    ///: a bare `verify()` with `require_attestation` FAILs closed on ANY
    /// build — core records no passing attestation, so `is_attested()` is false.
    /// This is the fail-open the audit flagged: a public options field must not
    /// silently do nothing on an appattest build.
    #[test]
    fn require_attestation_fails_closed_on_bare_verify() {
        let proof = proof_with_semantic_stage(1, 2, "US", vec![0xC0; 16]);
        let opts = VerifyOptions {
            now_ms: 0,
            max_age_s: i64::MAX / 2,
            hardware_pubkey: None,
            hw_key_source: "test",
            expect_region: None,
            expect_region_type: None, expect_region_contains: None, expect_region_contains_height_m: None,
            session_nonce: None,
            require_session_binding: false,
            require_schema_v2: false,
            require_attestation: true,
            allow_unbound_app_attest: false,
            require_verdict: None,
            validation_window: None,
            require_private_claims: false,
            require_verified_boot: false,
            android_revocations: None,
        };
        let r = verify(&proof, &opts);
        assert!(
            r.checks.iter().any(|c| c.name == "attestation-required" && c.status == Status::Fail),
            "require_attestation must FAIL closed on a bare verify()"
        );
        assert!(!r.is_valid());
        // Disarmed: no attestation-required check at all.
        let opts_off = VerifyOptions { require_attestation: false, allow_unbound_app_attest: false, ..opts };
        assert!(verify(&proof, &opts_off).checks.iter().all(|c| c.name != "attestation-required"));
    }

    ///: `require_attestation_check` Passes iff a hardware attestation
    /// affirmatively verified (is_attested), Fails when evidence is merely
    /// NOT-CHECKED — platform-agnostic (either app-attest OR attestation-root).
    #[test]
    fn require_attestation_check_reflects_is_attested() {
        let attested = Report { checks: vec![Check { name: "attestation-root", status: Status::Pass, detail: String::new() }], ..Report::new() };
        assert_eq!(require_attestation_check(&attested).status, Status::Pass);
        // iOS: app-attest PASS also counts (attestation-root stays NOT-CHECKED there).
        let ios = Report { checks: vec![Check { name: "app-attest", status: Status::Pass, detail: String::new() }], ..Report::new() };
        assert_eq!(require_attestation_check(&ios).status, Status::Pass);
        // Only NOT-CHECKED evidence → FAIL (the strip-the-evidence amplifier).
        let bare = Report { checks: vec![Check { name: "attestation-root", status: Status::NotChecked, detail: String::new() }], ..Report::new() };
        assert_eq!(require_attestation_check(&bare).status, Status::Fail);
    }

    ///: `region_asserted()` is true only when an expectation was supplied AND
    /// it held — never on the informational `region-claim` Pass emitted when no
    /// expectation was given.
    #[test]
    fn region_asserted_requires_expectation_and_all_region_checks_pass() {
        let claim = |s| Check { name: "region-claim", status: s, detail: String::new() };
        let rtype = |s| Check { name: "region-type", status: s, detail: String::new() };

        // No expectation → not asserted, even though region-claim passed.
        let none = Report { checks: vec![claim(Status::Pass)], region_expectation: false, ..Report::new() };
        assert!(!none.region_asserted());

        // Expectation + region-claim Pass → asserted.
        let ok = Report { checks: vec![claim(Status::Pass)], region_expectation: true, ..Report::new() };
        assert!(ok.region_asserted());

        // Expectation + region-claim Fail → not asserted.
        let failed = Report { checks: vec![claim(Status::Fail)], region_expectation: true, ..Report::new() };
        assert!(!failed.region_asserted());

        // region-type present and failing → not asserted, even with claim Pass.
        let type_fail = Report {
            checks: vec![claim(Status::Pass), rtype(Status::Fail)],
            region_expectation: true,
            ..Report::new()
        };
        assert!(!type_fail.region_asserted());

        // Both region checks pass → asserted.
        let type_ok = Report {
            checks: vec![claim(Status::Pass), rtype(Status::Pass)],
            region_expectation: true,
            ..Report::new()
        };
        assert!(type_ok.region_asserted());
    }

    /// item 4: the unarmed baseline — with no `--expect-region` /
    /// `--expect-region-type` / `--expect-region-contains`, `region-claim` is an
    /// informational PASS (it reports the claimed region), and `region_asserted()`
    /// is false because nothing was asserted. Complements the fail-closed armed
    /// cases; this "no expectation → Pass, not asserted" path was untested.
    #[test]
    fn no_region_expectation_passes_region_claim_and_is_not_asserted() {
        use crate::navigate::{proof_region::Region, CountryRegion, ProofRegion};
        let proof = LocationProof {
            claimed_region: Some(ProofRegion {
                region: Some(Region::Country(CountryRegion { iso_code: "US".into() })),
            }),
            ..Default::default()
        };
        let opts = VerifyOptions {
            now_ms: 0,
            max_age_s: i64::MAX / 2,
            hardware_pubkey: None,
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
        let report = verify(&proof, &opts);
        assert_eq!(
            report.checks.iter().find(|c| c.name == "region-claim").map(|c| c.status),
            Some(Status::Pass),
            "no expectation ⇒ region-claim is an informational PASS"
        );
        assert!(!report.region_asserted(), "no expectation supplied ⇒ nothing asserted");
    }

    ///: a matching semanticFields stage on a city/earth proof binds
    /// identity but NOT geometry under v1, so it reports Warn (not Pass) and
    /// `is_semantically_bound()` is false — while country stays Pass. Warn never
    /// rejects the proof.
    #[test]
    fn semantic_binding_warns_for_unbound_city_earth_geometry() {
        use crate::navigate::{CityRegion, EarthRegion};

        fn with_region(region: Region) -> LocationProof {
            let mut proof = LocationProof {
                spoofing_verdict: 1,
                level: 3,
                position_commitment: vec![0xC0; 16],
                claimed_region: Some(ProofRegion { region: Some(region) }),
                device_attestation: Some(DeviceAttestation {
                    integrity_verdict: Some(DeviceIntegrityVerdict { status: 3, ..Default::default() }),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let preimage = semantic_preimage(&proof);
            proof.stage_attestations.push(StageAttestation {
                stage: SEMANTIC_FIELDS_STAGE.to_string(),
                timestamp_ms: 1,
                data_hash: sha256(&preimage).to_vec(),
                signature: vec![],
                previous_hash: None,
            });
            proof
        }

        let city = with_region(Region::City(CityRegion {
            name: "SF".into(),
            center_lat: 37.77,
            center_lon: -122.42,
            radius_meters: 5000.0,
        }));
        let earth = with_region(Region::Earth(EarthRegion::default()));
        let country = with_region(Region::Country(CountryRegion { iso_code: "US".into() }));

        // City/earth: identity bound, geometry not → Warn.
        assert_eq!(semantic_status(&city), Status::Warn);
        assert_eq!(semantic_status(&earth), Status::Warn);
        // Country: identity IS the region → fully Pass.
        assert_eq!(semantic_status(&country), Status::Pass);

        // Warn must not reject the proof, but is_semantically_bound() is false.
        let mut r = Report::new();
        r.add_semantic_binding(&city, false);
        assert!(r.is_valid(), "Warn must not fail the proof");
        assert!(!r.is_semantically_bound(), "city geometry is not bound under v1");

        let mut rc = Report::new();
        rc.add_semantic_binding(&country, false);
        assert!(rc.is_semantically_bound(), "country is fully bound");

        // The Warn path must NOT weaken tamper detection of the *bound* fields:
        // editing the city name / verdict / level / commitment still FAILs (the
        // hash no longer matches). Only the uncovered geometry edit stays Warn.
        let mut renamed = city.clone();
        if let Some(Region::City(c)) = renamed.claimed_region.as_mut().and_then(|r| r.region.as_mut()) {
            c.name = "LA".into(); // bound identity edit
        }
        assert_eq!(semantic_status(&renamed), Status::Fail, "city name is bound; edit must FAIL");

        let mut reverdict = city.clone();
        reverdict.spoofing_verdict = 3;
        assert_eq!(semantic_status(&reverdict), Status::Fail, "verdict is bound; edit must FAIL");

        let mut recommit = city.clone();
        recommit.position_commitment[0] ^= 0xFF;
        assert_eq!(semantic_status(&recommit), Status::Fail, "commitment is bound; edit must FAIL");

        // The documented v1 gap: editing city geometry is NOT detected (stays Warn).
        let mut moved = city.clone();
        if let Some(Region::City(c)) = moved.claimed_region.as_mut().and_then(|r| r.region.as_mut()) {
            c.center_lat = 0.0;
            c.radius_meters = 2e7;
        }
        assert_eq!(semantic_status(&moved), Status::Warn, "geometry edit is the v1 gap: still Warn, not Fail");
    }

    /// — `octet-semantic-binding-v2` binds the city/earth GEOMETRY and the
    /// inside/outside verdict that v1 drops. A v2 proof is fully bound (city/earth
    /// Pass, not Warn), surfaces the signed verdict, and now detects tampering of
    /// the newly-bound fields.
    #[test]
    fn semantic_binding_v2_binds_geometry_and_verdict() {
        use crate::navigate::{
            proof_region::Region, CityRegion, DeviceIntegrityVerdict, EarthRegion, ProofRegion,
        };

        // A v2 proof: stage data_hash = SHA256(semantic_preimage_v2), plus a
        // signed inside/outside verdict.
        fn v2_proof(region: Region, verdict: i32) -> LocationProof {
            let mut proof = LocationProof {
                spoofing_verdict: 1,
                level: 3,
                position_commitment: vec![0xC0; 16],
                claimed_region: Some(ProofRegion { region: Some(region) }),
                location_verdict: verdict,
                device_attestation: Some(DeviceAttestation {
                    integrity_verdict: Some(DeviceIntegrityVerdict { status: 3, ..Default::default() }),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let preimage = semantic_preimage_v2(&proof);
            proof.stage_attestations.push(StageAttestation {
                stage: SEMANTIC_FIELDS_STAGE.to_string(),
                timestamp_ms: 1,
                data_hash: sha256(&preimage).to_vec(),
                signature: vec![],
                previous_hash: None,
            });
            proof
        }

        let city = CityRegion { name: "SF".into(), center_lat: 37.77, center_lon: -122.42, radius_meters: 5000.0 };
        let proof = v2_proof(Region::City(city.clone()), 2 /* OUTSIDE */);

        // City geometry is now bound → PASS (not the v1 Warn), fully bound.
        let mut r = Report::new();
        r.add_semantic_binding(&proof, false);
        assert_eq!(semantic_status(&proof), Status::Pass, "v2 binds city geometry → Pass");
        assert!(r.is_semantically_bound(), "v2 city is fully bound");
        // The signed verdict is surfaced (OUTSIDE), distinct from None/absent.
        assert_eq!(r.location_verdict(), Some(SignedLocationVerdict::Outside));

        // Tampering the newly-bound geometry now FAILs (the v1 gap is closed).
        let mut moved = proof.clone();
        if let Some(Region::City(c)) = moved.claimed_region.as_mut().and_then(|r| r.region.as_mut()) {
            c.radius_meters = 2e7;
        }
        assert_eq!(semantic_status(&moved), Status::Fail, "v2 binds geometry: radius edit must FAIL");

        // Tampering the signed verdict FAILs.
        let mut flipped = proof.clone();
        flipped.location_verdict = 1; // OUTSIDE → INSIDE
        assert_eq!(semantic_status(&flipped), Status::Fail, "v2 binds the verdict: flip must FAIL");

        // Earth v2 binds max_altitude.
        let earth = v2_proof(Region::Earth(EarthRegion { max_altitude_meters: 12000.0 }), 1);
        assert_eq!(semantic_status(&earth), Status::Pass, "v2 binds earth altitude → Pass");
        let mut earth_moved = earth.clone();
        if let Some(Region::Earth(e)) = earth_moved.claimed_region.as_mut().and_then(|r| r.region.as_mut()) {
            e.max_altitude_meters = 99999.0;
        }
        assert_eq!(semantic_status(&earth_moved), Status::Fail, "v2 binds earth max_altitude: edit must FAIL");

        // INDETERMINATE survives as itself; UNSPECIFIED ⇒ no signed verdict (still bound).
        let indet = v2_proof(Region::City(city.clone()), 3);
        let mut ri = Report::new();
        ri.add_semantic_binding(&indet, false);
        assert_eq!(ri.location_verdict(), Some(SignedLocationVerdict::Indeterminate));

        let unspec = v2_proof(Region::City(city), 0);
        let mut ru = Report::new();
        ru.add_semantic_binding(&unspec, false);
        assert_eq!(ru.location_verdict(), None, "UNSPECIFIED ⇒ no signed verdict");
        assert_eq!(semantic_status(&unspec), Status::Pass, "still v2-bound with an UNSPECIFIED verdict");
    }

    /// semantic-binding v3: binds the QUERIED region Q so a consumer reads a
    /// signed verdict for a specific region. Covers the fallback (v3→v2→v1), the
    /// one-way presence rule, the shape rule, Q exposure, and tamper.
    #[test]
    fn semantic_binding_v3_binds_query_region() {
        use crate::navigate::{
            proof_region::Region, CountryRegion, DeviceIntegrityVerdict, EllipseRegion,
            LatLon, ProofRegion, RegionRef,
        };

        // A v3 proof: stage data_hash = SHA256(semantic_preimage_v3), claimed
        // region Country, a signed verdict, and an optional bound query_region.
        fn v3_proof(verdict: i32, query: Option<RegionRef>) -> LocationProof {
            let mut proof = LocationProof {
                spoofing_verdict: 1,
                level: 2,
                position_commitment: vec![0xC0; 16],
                claimed_region: Some(ProofRegion {
                    region: Some(Region::Country(CountryRegion { iso_code: "AT".into() })),
                }),
                location_verdict: verdict,
                query_region: query,
                device_attestation: Some(DeviceAttestation {
                    integrity_verdict: Some(DeviceIntegrityVerdict { status: 3, ..Default::default() }),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let preimage = semantic_preimage_v3(&proof);
            proof.stage_attestations.push(StageAttestation {
                stage: SEMANTIC_FIELDS_STAGE.to_string(),
                timestamp_ms: 1,
                data_hash: sha256(&preimage).to_vec(),
                signature: vec![],
                previous_hash: None,
            });
            proof
        }

        fn report(proof: &LocationProof) -> Report {
            let mut r = Report::new();
            r.add_semantic_binding(proof, false);
            r
        }

        // Q = country AT, verdict INSIDE → v3 verifies, verdict + Q exposed.
        let at = RegionRef { region_type: 2, region_id: b"AT".to_vec() };
        let p = v3_proof(1, Some(at.clone()));
        let r = report(&p);
        assert_eq!(status_of(&r, "semantic-binding"), Status::Pass, "v3 binds → Pass");
        assert_eq!(status_of(&r, "query-region"), Status::Pass, "well-formed answered query");
        assert_eq!(r.location_verdict(), Some(SignedLocationVerdict::Inside));
        assert_eq!(r.query_region(), Some(&QueryRegion { region_type: 2, region_id: b"AT".to_vec() }));

        // query_region_ref agrees with the bound Q for the same country.
        let ref_at = query_region_ref(&ProofRegion {
            region: Some(Region::Country(CountryRegion { iso_code: "AT".into() })),
        });
        assert_eq!(ref_at, Some(QueryRegion { region_type: 2, region_id: b"AT".to_vec() }));

        // Disc as ellipse(lat,lon,r,r,+0.0): the reference the engine recomputes
        // for `contains(lat,lon,r)` must equal the bound Q's digest, and be
        // insensitive to +0.0 vs the packed heading.
        let disc = EllipseRegion {
            center: Some(LatLon { latitude: 48.2082, longitude: 16.3738 }),
            semi_major_m: 1500.5, semi_minor_m: 1500.5, heading_deg: 0.0,
        };
        let disc_region = ProofRegion { region: Some(Region::Ellipse(disc)) };
        let disc_ref = query_region_ref(&disc_region).expect("disc has a reference");
        assert_eq!(disc_ref.region_type, 4);
        let pd = v3_proof(1, Some(RegionRef { region_type: disc_ref.region_type, region_id: disc_ref.region_id.clone() }));
        let rd = report(&pd);
        assert_eq!(rd.query_region(), Some(&disc_ref), "bound disc Q equals query_region_ref");

        // city → unbound (no v2 region_id), query_region_ref = None.
        assert_eq!(
            query_region_ref(&ProofRegion { region: Some(Region::City(crate::navigate::CityRegion {
                name: "SF".into(), center_lat: 1.0, center_lon: 2.0, radius_meters: 3.0 })) }),
            None, "city is unbound");

        // No bound query (background): field 18 absent, verdict UNSPECIFIED → v3
        // still verifies, query-region Pass, Q None.
        let bg = v3_proof(0, None);
        let rb = report(&bg);
        assert_eq!(status_of(&rb, "semantic-binding"), Status::Pass, "v3 no-query verifies");
        assert_eq!(status_of(&rb, "query-region"), Status::Pass, "no bound query is valid");
        assert_eq!(rb.query_region(), None);
        assert_eq!(rb.location_verdict(), None);

        // One-way presence rule: verdict set + Q ABSENT is allowed (a city query),
        // Q stays None.
        let city_query = v3_proof(2 /* OUTSIDE */, None);
        let rc = report(&city_query);
        assert_eq!(status_of(&rc, "query-region"), Status::Pass, "verdict without Q is allowed");
        assert_eq!(rc.location_verdict(), Some(SignedLocationVerdict::Outside));
        assert_eq!(rc.query_region(), None, "no Q exposed without a bound query");

        // One-way presence rule (the failing direction): Q PRESENT + verdict
        // UNSPECIFIED → query-region FAIL. Signed self-consistently under v3, so the
        // hash matches and only the semantic rule catches it.
        let bad = v3_proof(0 /* UNSPECIFIED */, Some(at.clone()));
        let rbad = report(&bad);
        assert_eq!(status_of(&rbad, "semantic-binding"), Status::Pass, "hash matches v3");
        assert_eq!(status_of(&rbad, "query-region"), Status::Fail, "bound query with no answer");
        assert!(!rbad.is_valid());

        // Shape rule: a present q_type=3 (city) is invalid, and a wrong-length id.
        let city_present = v3_proof(1, Some(RegionRef { region_type: 3, region_id: b"whatever".to_vec() }));
        assert_eq!(status_of(&report(&city_present), "query-region"), Status::Fail, "city must not be a present Q");
        let wrong_len = v3_proof(1, Some(RegionRef { region_type: 2, region_id: vec![0u8; 32] }));
        assert_eq!(status_of(&report(&wrong_len), "query-region"), Status::Fail, "country id must be 2 bytes");

        // No downgrade by stripping Q: remove field 18 from a v3-with-Q proof; the
        // v3 hash (over q present) no longer matches, and v2/v1 differ in domain →
        // semantic-binding FAIL, not a silent v2 pass.
        let mut stripped = v3_proof(1, Some(at.clone()));
        stripped.query_region = None;
        assert_eq!(status_of(&report(&stripped), "semantic-binding"), Status::Fail, "stripping Q must FAIL");

        // Injected Q on a genuine v2 proof: sign the v2 preimage (no Q), then add
        // field 18. It verifies as v2, but the Q was never signed → semantic-binding
        // must FAIL (not PASS-with-Q-dropped), so an unsigned region can't sit next
        // to a PASS (, mirrors the SDK's on-device rule).
        let mut v2_injected = LocationProof {
            spoofing_verdict: 1, level: 2, position_commitment: vec![0xC0; 16],
            claimed_region: Some(ProofRegion { region: Some(Region::Country(CountryRegion { iso_code: "AT".into() })) }),
            location_verdict: 1,
            device_attestation: Some(DeviceAttestation {
                integrity_verdict: Some(DeviceIntegrityVerdict { status: 3, ..Default::default() }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let v2_hash = sha256(&semantic_preimage_v2(&v2_injected)).to_vec();
        v2_injected.stage_attestations.push(StageAttestation {
            stage: SEMANTIC_FIELDS_STAGE.to_string(), timestamp_ms: 1,
            data_hash: v2_hash, signature: vec![], previous_hash: None,
        });
        // Without Q it's a clean v2 PASS…
        assert_eq!(status_of(&report(&v2_injected), "semantic-binding"), Status::Pass, "genuine v2 passes");
        // …but injecting an (unsigned) Q must FAIL.
        v2_injected.query_region = Some(at);
        let rinj = report(&v2_injected);
        assert_eq!(status_of(&rinj, "semantic-binding"), Status::Fail, "injected Q on a v2 proof must FAIL");
        assert_eq!(rinj.query_region(), None, "no Q exposed for a non-v3 proof");
    }

    /// S2 cell sets (tag 8) under semantic binding v3: a cell-set claim and a
    /// cell-set query fold the `octet-region-cellset-v1` digest, and
    /// `query_region_ref` returns that digest. The preimage comes from the
    /// independent Go generator in `test-vectors/s2-region/generate/`.
    #[test]
    fn semantic_binding_v3_cell_set_vector() {
        use crate::navigate::{proof_region::Region, DeviceIntegrityVerdict, ProofRegion, RegionRef, S2CellSet};
        let raw = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/s2-region/vectors.json"));
        let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
        let cells = |v: &serde_json::Value| -> Vec<u64> {
            v.as_array().unwrap().iter().map(|h| u64::from_str_radix(h.as_str().unwrap(), 16).unwrap()).collect()
        };
        let vectors = doc["preimage_v3"].as_array().unwrap();
        assert!(!vectors.is_empty());
        for v in vectors {
            let name = v["name"].as_str().unwrap();
            let region = |key: &str| ProofRegion { region: Some(Region::CellSet(S2CellSet { cell_ids: cells(&v[key]) })) };
            let q = query_region_ref(&region("query_cells_hex")).expect("a cell set is a bindable query");
            assert_eq!(q.region_type, 8, "{name}");
            assert_eq!(hex::encode(&q.region_id), v["query_region_id_hex"].as_str().unwrap(), "{name}: query_region_ref");
            assert!(query_region_id_shape_ok(8, &q.region_id), "{name}: a 32-byte cell-set id is well-formed");
            assert!(!query_region_id_shape_ok(8, &q.region_id[..31]), "{name}: a short cell-set id is not");

            let proof = LocationProof {
                spoofing_verdict: v["spoofing_verdict"].as_i64().unwrap() as i32,
                level: v["level"].as_i64().unwrap() as i32,
                position_commitment: hex::decode(v["commitment_hex"].as_str().unwrap()).unwrap(),
                claimed_region: Some(region("claimed_cells_hex")),
                location_verdict: v["location_verdict"].as_i64().unwrap() as i32,
                query_region: Some(RegionRef { region_type: q.region_type, region_id: q.region_id.clone() }),
                device_attestation: Some(DeviceAttestation {
                    integrity_verdict: Some(DeviceIntegrityVerdict {
                        status: v["integrity_status"].as_i64().unwrap() as i32,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let pre = semantic_preimage_v3(&proof);
            assert_eq!(hex::encode(&pre), v["preimage_hex"].as_str().unwrap(), "{name}: v3 preimage");
            assert_eq!(hex::encode(crypto::sha256(&pre)), v["stage_hash_hex"].as_str().unwrap(), "{name}: stage hash");
            assert!(region_geometry_bound_v1(&proof), "{name}: a cell set's digest folds its whole geometry");
        }
    }

    /// S2 voxel sets (tag 9) under semantic binding v3, as for tag 8: a voxel-set
    /// claim and query fold the `octet-region-voxelset-v1` digest.
    #[test]
    fn semantic_binding_v3_voxel_set_vector() {
        use crate::navigate::{proof_region::Region, DeviceIntegrityVerdict, ProofRegion, RegionRef, S2Voxel, S2VoxelSet};
        let raw = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/s2-region/vectors.json"));
        let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
        let voxels = |v: &serde_json::Value| -> Vec<S2Voxel> {
            v.as_array()
                .unwrap()
                .iter()
                .map(|e| S2Voxel {
                    cell_id: u64::from_str_radix(e["cell_hex"].as_str().unwrap(), 16).unwrap(),
                    f_zoom: e["f_zoom"].as_u64().unwrap() as u32,
                    f_min: e["f_min"].as_i64().unwrap(),
                    f_max: e["f_max"].as_i64().unwrap(),
                })
                .collect()
        };
        let vectors = doc["voxel_set"]["preimage_v3"].as_array().unwrap();
        assert!(!vectors.is_empty());
        for v in vectors {
            let name = v["name"].as_str().unwrap();
            let region = |key: &str| ProofRegion { region: Some(Region::VoxelSet(S2VoxelSet { voxels: voxels(&v[key]) })) };
            let q = query_region_ref(&region("query_entries")).expect("a voxel set is a bindable query");
            assert_eq!(q.region_type, 9, "{name}");
            assert_eq!(hex::encode(&q.region_id), v["query_region_id_hex"].as_str().unwrap(), "{name}: query_region_ref");
            assert!(query_region_id_shape_ok(9, &q.region_id), "{name}: a 32-byte voxel-set id is well-formed");
            assert!(!query_region_id_shape_ok(9, &q.region_id[..31]), "{name}: a short voxel-set id is not");

            let proof = LocationProof {
                spoofing_verdict: v["spoofing_verdict"].as_i64().unwrap() as i32,
                level: v["level"].as_i64().unwrap() as i32,
                position_commitment: hex::decode(v["commitment_hex"].as_str().unwrap()).unwrap(),
                claimed_region: Some(region("claimed_entries")),
                location_verdict: v["location_verdict"].as_i64().unwrap() as i32,
                query_region: Some(RegionRef { region_type: q.region_type, region_id: q.region_id.clone() }),
                device_attestation: Some(DeviceAttestation {
                    integrity_verdict: Some(DeviceIntegrityVerdict {
                        status: v["integrity_status"].as_i64().unwrap() as i32,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let pre = semantic_preimage_v3(&proof);
            assert_eq!(hex::encode(&pre), v["preimage_hex"].as_str().unwrap(), "{name}: v3 preimage");
            assert_eq!(hex::encode(crypto::sha256(&pre)), v["stage_hash_hex"].as_str().unwrap(), "{name}: stage hash");
            assert!(region_geometry_bound_v1(&proof), "{name}: a voxel set's digest folds its whole geometry");
        }
    }

    /// Build a `ProofRegion` oneof from a golden-vector region object
    /// (`{"kind": "ellipse" | "country" | "subdivision" | "earth", ...}`).
    fn build_region(v: &serde_json::Value) -> crate::navigate::proof_region::Region {
        use crate::navigate::{
            proof_region::Region, CountryRegion, EarthRegion, EllipseRegion, LatLon, SubdivisionRegion,
        };
        match v["kind"].as_str().expect("region kind") {
            "ellipse" => Region::Ellipse(EllipseRegion {
                center: Some(LatLon { latitude: v["lat"].as_f64().unwrap(), longitude: v["lon"].as_f64().unwrap() }),
                semi_major_m: v["semi_major_m"].as_f64().unwrap(),
                semi_minor_m: v["semi_minor_m"].as_f64().unwrap(),
                heading_deg: v["heading_deg"].as_f64().unwrap(),
            }),
            "country" => Region::Country(CountryRegion { iso_code: v["iso"].as_str().unwrap().into() }),
            "subdivision" => Region::Subdivision(SubdivisionRegion { iso_code: v["iso"].as_str().unwrap().into() }),
            "earth" => Region::Earth(EarthRegion { max_altitude_meters: v["max_altitude_m"].as_f64().unwrap() }),
            other => panic!("unhandled region kind {other}"),
        }
    }

    /// A proof carrying a golden vector's semantic fields (no stages yet).
    fn proof_from_vector_input(inp: &serde_json::Value, query_region: &serde_json::Value) -> LocationProof {
        use crate::navigate::{DeviceIntegrityVerdict, ProofRegion, RegionRef};
        LocationProof {
            spoofing_verdict: inp["spoofing_verdict"].as_i64().unwrap() as i32,
            level: inp["level"].as_i64().unwrap() as i32,
            position_commitment: hex::decode(inp["commitment_hex"].as_str().unwrap()).unwrap(),
            claimed_region: Some(ProofRegion { region: Some(build_region(&inp["claimed_region"])) }),
            location_verdict: inp["location_verdict"].as_i64().unwrap() as i32,
            query_region: query_region.as_object().map(|_| RegionRef {
                region_type: query_region["region_type"].as_u64().unwrap() as u32,
                region_id: hex::decode(query_region["region_id_hex"].as_str().unwrap()).unwrap(),
            }),
            device_attestation: Some(DeviceAttestation {
                integrity_verdict: Some(DeviceIntegrityVerdict {
                    status: inp["integrity_status"].as_i64().unwrap_or(0) as i32,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// A cell-set answer (query type 8): the verdict-tier label, and the one-sided
    /// `cellset-consistency` check against the relying party's set.
    #[test]
    fn cell_set_answer_tier_and_consistency() {
        use crate::navigate::{proof_region::Region, CountryRegion, EllipseRegion, LatLon, ProofRegion, RegionRef, S2CellSet};
        let london = crate::s2::leaf_from_lat_lng(51.5074, -0.1278).unwrap();
        let tokyo = crate::s2::leaf_from_lat_lng(35.6762, 139.6503).unwrap();
        let set = vec![crate::s2::parent(london, 12)];
        let disc = |lat: f64, lon: f64, r: f64| Region::Ellipse(EllipseRegion {
            center: Some(LatLon { latitude: lat, longitude: lon }), semi_major_m: r, semi_minor_m: r, heading_deg: 0.0,
        });
        let cells = |ids: Vec<u64>| Region::CellSet(S2CellSet { cell_ids: ids });
        let proof = |claim: Region, verdict: i32, q: &[u64]| {
            let mut p = LocationProof {
                spoofing_verdict: 2,
                level: 2,
                position_commitment: vec![0xC0; 16],
                claimed_region: Some(ProofRegion { region: Some(claim) }),
                location_verdict: verdict,
                query_region: Some(RegionRef { region_type: 8, region_id: crate::s2::cell_set_digest(q).to_vec() }),
                ..Default::default()
            };
            let h = sha256(&semantic_preimage_v3(&p)).to_vec();
            push_semantic_stage(&mut p, h);
            p
        };
        let consistency = |claim: Region, verdict: i32| {
            let p = proof(claim, verdict, &set);
            let r = verdict_report(&p, None);
            assert_eq!(has(&r, "semantic-binding"), Some(Status::Pass));
            cell_set_consistency_check(&p, &r, &set)
        };
        let (inside, outside, indeterminate) = (1, 2, 3);

        // The tier label covers a cell-set answer, as a disc answer.
        let p = proof(Region::Country(CountryRegion { iso_code: "GB".into() }), inside, &set);
        let r = verdict_report(&p, None);
        assert!(r.checks.iter().any(|c| c.name == "verdict-tier" && c.status == Status::Pass
            && c.detail == "cell-set answer signed PLAUSIBLE, not VERIFIED (use --require-verdict verified to refuse it)"),
            "{:?}", r.checks.iter().map(|c| &c.detail).collect::<Vec<_>>());

        // A 10 m disc around a point in the set: wholly inside it.
        assert_eq!(consistency(disc(51.5074, -0.1278, 10.0), inside).status, Status::Pass);
        assert_eq!(consistency(disc(51.5074, -0.1278, 10.0), indeterminate).status, Status::Pass);
        let c = consistency(disc(51.5074, -0.1278, 10.0), outside);
        assert_eq!(c.status, Status::Fail, "{}", c.detail);
        assert!(c.detail.contains("wholly inside"), "{}", c.detail);
        // A disc in Tokyo: wholly outside.
        let c = consistency(disc(35.6762, 139.6503, 1000.0), inside);
        assert_eq!(c.status, Status::Fail, "{}", c.detail);
        assert!(c.detail.contains("wholly outside"), "{}", c.detail);
        assert_eq!(consistency(disc(35.6762, 139.6503, 1000.0), outside).status, Status::Pass);
        // A 100 km disc straddles the set: nothing contradicts.
        for v in [inside, outside, indeterminate] {
            assert_eq!(consistency(disc(51.5074, -0.1278, 100_000.0), v).status, Status::Pass);
        }
        // Cell-set claims, exactly.
        assert_eq!(consistency(cells(vec![crate::s2::parent(london, 16)]), outside).status, Status::Fail);
        assert_eq!(consistency(cells(vec![crate::s2::parent(tokyo, 16)]), inside).status, Status::Fail);
        assert_eq!(consistency(cells(vec![crate::s2::parent(london, 10)]), outside).status, Status::Pass);
        // No geometry, or not the bound set: not checked.
        assert_eq!(consistency(Region::Country(CountryRegion { iso_code: "GB".into() }), outside).status, Status::NotChecked);
        let p = proof(disc(51.5074, -0.1278, 10.0), outside, &set);
        let r = verdict_report(&p, None);
        assert_eq!(cell_set_consistency_check(&p, &r, &[crate::s2::parent(tokyo, 12)]).status, Status::NotChecked);
    }

    /// Push a `semanticFields` stage carrying `hash`, as the signer would.
    fn push_semantic_stage(proof: &mut LocationProof, hash: Vec<u8>) {
        proof.stage_attestations.push(StageAttestation {
            stage: SEMANTIC_FIELDS_STAGE.to_string(),
            timestamp_ms: 1,
            data_hash: hash,
            signature: vec![],
            previous_hash: None,
        });
    }

    /// Cross-repo golden vectors for v4 (committed licence): each vector's v4
    /// preimage is derived by `generate.py` from the frozen v3 bytes. Pins the
    /// preimage hex and its SHA-256, and the pass/fail behaviour: the licence is
    /// exposed only on a v4 pass, and an edited, removed or injected licence FAILs.
    #[test]
    fn semantic_binding_v4_golden_vectors() {
        let raw = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/semantic-binding-v4/vectors.json"));
        let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 6, "3 positive + 3 negative v4 vectors");

        for v in vectors {
            let name = v["name"].as_str().unwrap();
            let signed = &v["signed"];
            let mut proof = proof_from_vector_input(&v["input"], &v["query_region"]);

            // 1. Byte parity of what was signed: a v4 preimage over the signed
            //    licence, or (for the injected-licence case) the v3 preimage.
            proof.committed_license_id = signed["committed_license_id"].as_str().unwrap_or("").to_string();
            let pre = match signed["domain"].as_str().unwrap() {
                "octet-semantic-binding-v4" => semantic_preimage_v4(&proof),
                "octet-semantic-binding-v3" => semantic_preimage_v3(&proof),
                d => panic!("{name}: unexpected domain {d}"),
            };
            assert_eq!(hex::encode(&pre), signed["preimage_hex"].as_str().unwrap(), "{name}: preimage bytes");
            assert_eq!(hex::encode(sha256(&pre)), signed["stage_hash_hex"].as_str().unwrap(), "{name}: stage hash");

            // 2. Verify what is presented: field 21 as the vector gives it.
            proof.committed_license_id = v["presented_license_id"].as_str().unwrap_or("").to_string();
            push_semantic_stage(&mut proof, hex::decode(signed["stage_hash_hex"].as_str().unwrap()).unwrap());
            let mut r = Report::new();
            r.add_semantic_binding(&proof, false);
            match v["expect"].as_str().unwrap() {
                "pass" => {
                    assert_eq!(status_of(&r, "semantic-binding"), Status::Pass, "{name}: PASS");
                    assert_eq!(r.committed_license(), v["presented_license_id"].as_str(), "{name}: licence exposed");
                    assert_eq!(r.query_region().is_some(), v["query_region"].is_object(), "{name}: Q exposed iff bound");
                    assert!(r.location_verdict().is_some() == (v["input"]["location_verdict"].as_i64() != Some(0)),
                        "{name}: signed verdict surfaced");
                }
                "fail" => {
                    assert_eq!(status_of(&r, "semantic-binding"), Status::Fail, "{name}: FAIL");
                    assert_eq!(r.committed_license(), None, "{name}: no licence on a failed binding");
                }
                e => panic!("{name}: unexpected expect {e}"),
            }
        }
    }

    /// v4 always carries a canonical licence id. A signer that hashed an empty,
    /// uppercase, unhyphenated or short id under v4 still FAILs: nothing is
    /// normalised, and there is no second way to say "no licence".
    #[test]
    fn v4_with_a_non_canonical_licence_fails() {
        let raw = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/semantic-binding-v4/vectors.json"));
        let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
        let v = &doc["vectors"][0];
        for bad in [
            "",
            "7C9E6679-7425-40DE-944B-E07FC1F90AE7",
            "7c9e6679742540de944be07fc1f90ae7",
            "7c9e6679-7425-40de-944b-e07fc1f90ae",
            "{7c9e6679-7425-40de-944b-e07fc1f90ae7}",
            "7c9e6679-7425-40de-944b-e07fc1f90ag7",
            "7c9e6679_7425_40de_944b_e07fc1f90ae7",
        ] {
            let mut proof = proof_from_vector_input(&v["input"], &v["query_region"]);
            proof.committed_license_id = bad.to_string();
            let hash = sha256(&semantic_preimage_v4(&proof)).to_vec();
            push_semantic_stage(&mut proof, hash);
            let mut r = Report::new();
            r.add_semantic_binding(&proof, false);
            assert_eq!(status_of(&r, "semantic-binding"), Status::Fail, "{bad:?} under v4 ⇒ FAIL");
            assert_eq!(r.committed_license(), None, "{bad:?}: no licence exposed");
            assert!(!license_id_canonical(bad), "{bad:?} is not canonical");
        }
        assert!(license_id_canonical("7c9e6679-7425-40de-944b-e07fc1f90ae7"));
        assert!(license_id_canonical("00000000-0000-0000-0000-000000000000"));
    }

    /// A licence injected onto a v2 or v1 proof was never signed: FAIL, as on v3.
    #[test]
    fn licence_on_a_v2_or_v1_proof_fails() {
        let raw = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/semantic-binding-v3/vectors.json"));
        let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
        // no_query: no query region, so the same fields also bind under v2 and v1.
        let v = doc["vectors"].as_array().unwrap().iter().find(|v| v["name"] == "no_query").unwrap();
        for (label, pre) in [("v2", semantic_preimage_v2 as fn(&LocationProof) -> Vec<u8>), ("v1", semantic_preimage)] {
            let mut proof = proof_from_vector_input(&v["input"], &v["query_region"]);
            let hash = sha256(&pre(&proof)).to_vec();
            push_semantic_stage(&mut proof, hash);

            let mut clean = Report::new();
            clean.add_semantic_binding(&proof, false);
            assert_ne!(status_of(&clean, "semantic-binding"), Status::Fail, "{label}: verifies without a licence");

            proof.committed_license_id = "7c9e6679-7425-40de-944b-e07fc1f90ae7".into();
            let mut r = Report::new();
            r.add_semantic_binding(&proof, false);
            assert_eq!(status_of(&r, "semantic-binding"), Status::Fail, "{label} + licence ⇒ FAIL");
            assert_eq!(r.committed_license(), None);
        }
    }

    /// A claimed region from a claim-privacy vector (`kind` + fields).
    fn claim_region(v: &serde_json::Value) -> crate::navigate::ProofRegion {
        use crate::navigate::{
            proof_region::Region, BoundingBox3DRegion, CityRegion, CountryRegion, EarthRegion, EllipseRegion, LatLon,
        };
        let f = |k: &str| v[k].as_f64().unwrap_or_else(|| panic!("{k} in {v}"));
        let region = match v["kind"].as_str().unwrap() {
            "city" => Region::City(CityRegion {
                name: v["name"].as_str().unwrap().into(),
                center_lat: f("center_lat"),
                center_lon: f("center_lon"),
                radius_meters: f("radius_meters"),
            }),
            "ellipse" => Region::Ellipse(EllipseRegion {
                center: Some(LatLon { latitude: v["center"]["lat"].as_f64().unwrap(), longitude: v["center"]["lon"].as_f64().unwrap() }),
                semi_major_m: f("semi_major_m"),
                semi_minor_m: f("semi_minor_m"),
                heading_deg: f("heading_deg"),
            }),
            "bounding_box_3d" => Region::BoundingBox3d(BoundingBox3DRegion {
                min_latitude: f("min_latitude"),
                max_latitude: f("max_latitude"),
                min_longitude: f("min_longitude"),
                max_longitude: f("max_longitude"),
                min_altitude: f("min_altitude"),
                max_altitude: f("max_altitude"),
            }),
            "country" => Region::Country(CountryRegion { iso_code: v["iso_code"].as_str().unwrap().into() }),
            "earth" => Region::Earth(EarthRegion { max_altitude_meters: f("max_altitude_meters") }),
            k => panic!("unhandled claim kind {k}"),
        };
        crate::navigate::ProofRegion { region: Some(region) }
    }

    /// The SDK's claim-privacy vectors (`test-vectors/claim-privacy/`): every
    /// labelled claim classifies as the SDK labels it; every claim the SDK builds is
    /// SNAPPED at the SDK's grid level (discs) and has the SDK's v2 region digest,
    /// so the semantic binding covers the snapped bytes unchanged; and the pinned
    /// constants agree with the classifier's tables.
    #[test]
    fn claim_privacy_vectors() {
        use crate::claim_privacy::{classify, ClaimPrivacy};
        let raw = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/claim-privacy/vectors.json"));
        let doc: serde_json::Value = serde_json::from_str(raw).unwrap();

        let labelled = doc["classification"].as_array().unwrap();
        assert_eq!(labelled.len(), 29);
        for v in labelled {
            let name = v["name"].as_str().unwrap();
            let got = classify(Some(&claim_region(&v["claimed_region"])));
            assert_eq!(got.label(), v["claim_privacy"].as_str().unwrap(), "{name}");
        }

        let mut built = 0;
        for v in doc["claims"].as_array().unwrap() {
            let name = v["name"].as_str().unwrap();
            let e = &v["expected"];
            if e["claimed_region"].is_null() {
                assert!(e["claim"].is_null(), "{name}: no claim at this level");
                continue;
            }
            built += 1;
            let region = claim_region(&e["claimed_region"]);
            // The decimal JSON numbers parse to exactly the bits the SDK emitted.
            for (k, bits) in e["f64_bits_hex"].as_object().unwrap() {
                let x = match k.split_once('.') {
                    Some((a, b)) => e["claimed_region"][a][b].as_f64(),
                    None => e["claimed_region"][k].as_f64(),
                }.unwrap();
                assert_eq!(format!("{:016x}", x.to_bits()), bits.as_str().unwrap(), "{name}: {k} bits");
            }
            let want = match e["claimed_region"]["kind"].as_str().unwrap() {
                "ellipse" => ClaimPrivacy::Snapped { grid_level: Some(e["grid_level"].as_u64().unwrap() as u32) },
                _ => ClaimPrivacy::Snapped { grid_level: None },
            };
            assert_eq!(classify(Some(&region)), want, "{name}");

            let proof = LocationProof { claimed_region: Some(region), ..Default::default() };
            let (region_type, region_id) = semantic_region_v2(&proof);
            assert_eq!(region_type, e["region_type"].as_u64().unwrap() as u32, "{name}: region_type");
            assert_eq!(hex::encode(region_id), e["region_id_v2_hex"].as_str().unwrap(), "{name}: v2 region digest");
        }
        assert_eq!(built, 20, "claims the SDK builds");

        let c = &doc["constants"];
        let rho: Vec<(u32, f64)> = (2..=12).map(|l| (l, c["rho_m"][l.to_string()].as_f64().unwrap())).collect();
        assert_eq!(rho, crate::claim_privacy::tables::RHO_M.to_vec(), "rho table");
        let ladder: Vec<f64> = c["accuracy_ladder_m"].as_array().unwrap().iter().map(|x| x.as_f64().unwrap()).collect();
        assert_eq!(ladder, crate::claim_privacy::tables::LADDER_M.to_vec(), "accuracy ladder");
        assert_eq!(c["vertical_step_m"].as_f64(), Some(64.0));
        assert_eq!((c["city_level"].as_u64(), c["city_radius_m"].as_f64(), c["city_name"].as_str()), (Some(2), Some(50_000.0), Some("auto")));
        assert_eq!(c["disc_levels"], serde_json::json!([3, 12]));
    }

    /// Through `verify()`: a legacy city claim WARNs `claim-privacy` by default and
    /// FAILs with `require_private_claims`; a snapped one PASSes; a country claim
    /// gets no line.
    #[test]
    fn claim_privacy_check_in_verify() {
        use crate::claim_privacy::ClaimPrivacy;
        use crate::navigate::{proof_region::Region, CityRegion, CountryRegion, ProofRegion};
        let city = |lat: f64, lon: f64| ProofRegion {
            region: Some(Region::City(CityRegion { name: "auto".into(), center_lat: lat, center_lon: lon, radius_meters: 50_000.0 })),
        };
        let run = |region: ProofRegion, require: bool| {
            let proof = LocationProof { claimed_region: Some(region), ..Default::default() };
            verify(&proof, &VerifyOptions {
                now_ms: 0, max_age_s: 300, hardware_pubkey: None, hw_key_source: "test",
                expect_region: None, expect_region_type: None, expect_region_contains: None,
                expect_region_contains_height_m: None, session_nonce: None,
                require_session_binding: false, require_schema_v2: false, require_attestation: false,
                allow_unbound_app_attest: false, require_verdict: None, validation_window: None,
                require_private_claims: require,
                require_verified_boot: false,
                android_revocations: None,
            })
        };
        let line = |r: &Report| r.checks.iter().find(|c| c.name == "claim-privacy").map(|c| c.status);

        let legacy = run(city(12.345678901, 23.456789012), false);
        assert_eq!(line(&legacy), Some(Status::Warn));
        assert_eq!(legacy.claim_privacy(), Some(ClaimPrivacy::Legacy));
        assert_eq!(line(&run(city(12.345678901, 23.456789012), true)), Some(Status::Fail));

        let snapped = run(city(12.375, 23.375), true);
        assert_eq!(line(&snapped), Some(Status::Pass));
        assert_eq!(snapped.claim_privacy(), Some(ClaimPrivacy::Snapped { grid_level: None }));

        let country = run(ProofRegion { region: Some(Region::Country(CountryRegion { iso_code: "AT".into() })) }, true);
        assert_eq!(line(&country), None);
        assert_eq!(country.claim_privacy(), Some(ClaimPrivacy::NotApplicable));
    }

    /// Field 20 under `claim-privacy`. On a proof bound under v4 (SDK 4.0.0) a
    /// centred or non-ellipse `nominal_region` FAILs whatever the options; a
    /// centre-less ellipse passes. On an older proof a centre discloses the
    /// position: WARN, or FAIL with `require_private_claims`.
    #[test]
    fn claim_privacy_covers_field20() {
        use crate::claim_privacy::ClaimPrivacy;
        use crate::navigate::{proof_region::Region, EllipseRegion, H3PolygonSet, LatLon, LocationUncertainty};
        let ellipse = |center: Option<LatLon>| crate::navigate::ProofRegion {
            region: Some(Region::Ellipse(EllipseRegion { center, semi_major_m: 12.0, semi_minor_m: 8.0, heading_deg: 30.0 })),
        };
        let h3 = crate::navigate::ProofRegion {
            region: Some(Region::H3PolygonSet(H3PolygonSet { cell_ids: vec![0x8a1fb46622dffff] })),
        };
        let centred = ellipse(Some(LatLon { latitude: 51.5, longitude: -0.12 }));
        let with = |mut p: LocationProof, nominal: crate::navigate::ProofRegion| {
            p.uncertainty = Some(LocationUncertainty { nominal_region: Some(nominal), ..Default::default() });
            p
        };
        let check = |p: &LocationProof, require: bool| {
            let mut r = Report::new();
            r.add_semantic_binding(p, false);
            r.add_claim_privacy(p, require);
            let st = r.checks.iter().find(|c| c.name == "claim-privacy").map(|c| c.status);
            (st, r.claim_privacy())
        };

        // A proof that passes v4: the `v4_country_outside` golden vector. Its claim
        // is a country, so only field 20 decides the claim-privacy line.
        let raw = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/semantic-binding-v4/vectors.json"));
        let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
        let v = doc["vectors"].as_array().unwrap().iter().find(|v| v["name"] == "v4_country_outside").unwrap();
        let mut v4 = proof_from_vector_input(&v["input"], &v["query_region"]);
        v4.committed_license_id = v["signed"]["committed_license_id"].as_str().unwrap().into();
        push_semantic_stage(&mut v4, hex::decode(v["signed"]["stage_hash_hex"].as_str().unwrap()).unwrap());

        assert_eq!(check(&v4, false), (None, Some(ClaimPrivacy::NotApplicable)), "country claim, no field 20");
        assert_eq!(check(&with(v4.clone(), ellipse(None)), false).0, Some(Status::Pass), "v4, centre-less ellipse");
        for (label, nominal) in [("centred ellipse", centred.clone()), ("H3 set", h3.clone())] {
            let (st, cp) = check(&with(v4.clone(), nominal), false);
            assert_eq!(st, Some(Status::Fail), "v4, {label}: FAIL without the flag");
            assert_eq!(cp, Some(ClaimPrivacy::Legacy), "v4, {label}");
        }

        // An older proof (no v4 binding) with a centred field 20: WARN, FAIL on opt-in.
        let old = with(LocationProof::default(), centred);
        assert_eq!(check(&old, false), (Some(Status::Warn), Some(ClaimPrivacy::Legacy)));
        assert_eq!(check(&old, true).0, Some(Status::Fail));
    }

    /// Cross-repo golden vectors: the v3 preimage this verifier derives must
    /// be **byte-identical** to the SDK's independent generator (`gen-semantic-v3-
    /// vectors.py`, mirrored on iOS + Android). Pins the preimage hex, its SHA-256,
    /// the `query_region_ref` digest, and the pass/fail + Q-exposure behaviour for
    /// all 9 vectors — so a framing drift on any side fails CI on both repos.
    #[test]
    fn semantic_binding_v3_golden_vectors() {
        use crate::navigate::{DeviceIntegrityVerdict, ProofRegion, RegionRef};

        // Both the base v3 set and the disc-verdict set share one format and
        // one preimage; run the same byte-parity assertions over both files.
        let files: [(&str, &str); 2] = [
            ("vectors.json", include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/semantic-binding-v3/vectors.json"))),
            ("disc-verdict.json", include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/semantic-binding-v3/disc-verdict.json"))),
        ];
        let mut total = 0usize;
        for (fname, raw) in files {
        let doc: serde_json::Value = serde_json::from_str(raw).unwrap_or_else(|e| panic!("{fname} parses: {e}"));
        let vectors = doc["vectors"].as_array().unwrap_or_else(|| panic!("{fname} vectors array"));
        assert!(!vectors.is_empty(), "{fname} has no vectors");
        total += vectors.len();

        for v in vectors {
            let name = v["name"].as_str().unwrap();
            let inp = &v["input"];
            let qr_field = v["query_region"].as_object().map(|_| RegionRef {
                region_type: v["query_region"]["region_type"].as_u64().unwrap() as u32,
                region_id: hex::decode(v["query_region"]["region_id_hex"].as_str().unwrap()).unwrap(),
            });

            let mut proof = LocationProof {
                spoofing_verdict: inp["spoofing_verdict"].as_i64().unwrap() as i32,
                level: inp["level"].as_i64().unwrap() as i32,
                position_commitment: hex::decode(inp["commitment_hex"].as_str().unwrap()).unwrap(),
                claimed_region: Some(ProofRegion { region: Some(build_region(&inp["claimed_region"])) }),
                location_verdict: inp["location_verdict"].as_i64().unwrap() as i32,
                query_region: qr_field,
                device_attestation: Some(DeviceAttestation {
                    integrity_verdict: Some(DeviceIntegrityVerdict {
                        status: inp["integrity_status"].as_i64().unwrap_or(0) as i32,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            };

            let is_tamper = name.contains("tamper");

            // 1. Preimage byte-parity with the SDK's independent generator.
            let mine = semantic_preimage_v3(&proof);
            assert_eq!(hex::encode(&mine), v["preimage_hex"].as_str().unwrap(),
                "{name}: v3 preimage bytes must equal the SDK generator's");

            // 2. Its SHA-256 == the stage hash (and, for the tamper vector, must NOT
            //    match the original stage hash the vector carries).
            let mine_hash = hex::encode(sha256(&mine));
            if is_tamper {
                assert_ne!(mine_hash, v["stage_hash_hex"].as_str().unwrap(),
                    "{name}: an edited query_region must not re-derive the original stage hash");
            } else {
                assert_eq!(mine_hash, v["stage_hash_hex"].as_str().unwrap(), "{name}: stage hash");
            }

            // 3. query_region_ref digest parity (when a query is present). The km and
            //    metre discs both normalise to 1500.5 m, so both hit the same q_id.
            if inp["query"].is_object() {
                let got = query_region_ref(&ProofRegion { region: Some(build_region(&inp["query"])) })
                    .expect("a bound query has a reference");
                assert_eq!(got.region_type, v["query_region"]["region_type"].as_u64().unwrap() as u32, "{name}: q_type");
                assert_eq!(hex::encode(&got.region_id), v["query_region"]["region_id_hex"].as_str().unwrap(),
                    "{name}: query_region_ref digest parity");
            }

            // 4. Full check via the real path: a semanticFields stage carrying the
            //    SDK's stage hash. Non-tamper ⇒ PASS + Q exposed iff a query is bound;
            //    tamper ⇒ FAIL.
            proof.stage_attestations.push(StageAttestation {
                stage: SEMANTIC_FIELDS_STAGE.to_string(),
                timestamp_ms: 1,
                data_hash: hex::decode(v["stage_hash_hex"].as_str().unwrap()).unwrap(),
                signature: vec![],
                previous_hash: None,
            });
            let mut r = Report::new();
            r.add_semantic_binding(&proof, false);
            if is_tamper {
                assert_eq!(status_of(&r, "semantic-binding"), Status::Fail, "{name}: tamper ⇒ FAIL");
            } else {
                assert_eq!(status_of(&r, "semantic-binding"), Status::Pass, "{name}: PASS");
                if v["query_region"].is_object() {
                    let q = r.query_region().unwrap_or_else(|| panic!("{name}: Q exposed"));
                    assert_eq!(q.region_type, v["query_region"]["region_type"].as_u64().unwrap() as u32, "{name}: exposed q_type");
                } else {
                    assert_eq!(r.query_region(), None, "{name}: no bound query");
                }
            }
        }
        }
        assert_eq!(total, 14, "expected 9 base v3 + 5 disc-verdict golden vectors");
    }

    /// "Disc over water": the phone can't name a country, so the CLAIMED
    /// region is earth — but the proof is still bound to the DISC (query_region
    /// type 4), not an earth query. A type-4 query with an earth claim must verify.
    #[test]
    fn v3_disc_query_with_earth_claim_verifies() {
        use crate::navigate::{
            proof_region::Region, DeviceIntegrityVerdict, EarthRegion, EllipseRegion, LatLon,
            ProofRegion, RegionRef,
        };

        // A real disc reference (type 4) via the canonical digest.
        let dref = query_region_ref(&ProofRegion {
            region: Some(Region::Ellipse(EllipseRegion {
                center: Some(LatLon { latitude: 51.5, longitude: 0.0 }),
                semi_major_m: 2000.0, semi_minor_m: 2000.0, heading_deg: 0.0,
            })),
        }).expect("disc has a reference");
        assert_eq!(dref.region_type, 4);

        let mut proof = LocationProof {
            spoofing_verdict: 1,
            level: 1,
            position_commitment: vec![0xC0; 16],
            // Claim is EARTH (no country nameable offshore) …
            claimed_region: Some(ProofRegion { region: Some(Region::Earth(EarthRegion { max_altitude_meters: 10000.0 })) }),
            location_verdict: 2, // OUTSIDE the disc
            // … but the query is still the DISC (type 4).
            query_region: Some(RegionRef { region_type: dref.region_type, region_id: dref.region_id.clone() }),
            device_attestation: Some(DeviceAttestation {
                integrity_verdict: Some(DeviceIntegrityVerdict { status: 3, ..Default::default() }),
                ..Default::default()
            }),
            ..Default::default()
        };
        proof.stage_attestations.push(StageAttestation {
            stage: SEMANTIC_FIELDS_STAGE.to_string(),
            timestamp_ms: 1,
            data_hash: sha256(&semantic_preimage_v3(&proof)).to_vec(),
            signature: vec![],
            previous_hash: None,
        });

        let mut r = Report::new();
        r.add_semantic_binding(&proof, false);
        assert_eq!(status_of(&r, "semantic-binding"), Status::Pass, "earth claim + disc query binds under v3");
        assert_eq!(status_of(&r, "query-region"), Status::Pass, "the disc query is well-formed and answered");
        assert_eq!(r.location_verdict(), Some(SignedLocationVerdict::Outside));
        let q = r.query_region().expect("disc Q exposed");
        assert_eq!(q.region_type, 4, "bound query stays the disc, not earth");
        assert_eq!(q.region_id, dref.region_id);
    }

    /// v1 proofs stay accepted (cutover tolerance) and expose no signed verdict —
    /// absent ⇒ absent.
    #[test]
    fn v1_proof_exposes_no_signed_location_verdict() {
        let proof = proof_with_semantic_stage(1, 3, "US", vec![0xC0; 16]);
        let mut r = Report::new();
        r.add_semantic_binding(&proof, false);
        assert_eq!(semantic_status(&proof), Status::Pass, "v1 country still binds (identity)");
        assert_eq!(r.location_verdict(), None, "v1 proof carries no signed verdict");
    }

    /// CROSS-REPO GOLDEN PIN: `SHA256(semantic_preimage_v2)` must
    /// equal the hex pinned on both signers + an independent Python
    /// reference — byte-identity across all four consumers. Canonical inputs:
    /// commitment = 32×0x11, spoofing_verdict = VERIFIED(1), integrity_status = 3,
    /// city = "Springfield"/39.7817/-89.6501/5000.0, earth max_altitude 10000.0.


    #[test]
    fn semantic_preimage_v2_matches_sdk_golden_vectors() {
        use crate::navigate::{
            proof_region::Region, CityRegion, CountryRegion, DeviceIntegrityVerdict, EarthRegion,
            ProofRegion, SubdivisionRegion,
        };
        fn hex(b: &[u8]) -> String {
            b.iter().map(|x| format!("{x:02x}")).collect()
        }
        fn vector(region: Region, level: i32, verdict: i32) -> String {
            let proof = LocationProof {
                spoofing_verdict: 1,
                level,
                position_commitment: vec![0x11; 32],
                claimed_region: Some(ProofRegion { region: Some(region) }),
                location_verdict: verdict,
                device_attestation: Some(DeviceAttestation {
                    integrity_verdict: Some(DeviceIntegrityVerdict { status: 3, ..Default::default() }),
                    ..Default::default()
                }),
                ..Default::default()
            };
            hex(&sha256(&semantic_preimage_v2(&proof)))
        }
        let city = || Region::City(CityRegion {
            name: "Springfield".into(),
            center_lat: 39.7817,
            center_lon: -89.6501,
            radius_meters: 5000.0,
        });
        // ProofLevel: ON_EARTH=1, COUNTRY=2, CITY=3, SUBDIVISION=6.
        // country = "US", subdivision = "US-CA" (the SDK's canonical values,
        // confirmed against the pinned hex). ProofLevel: ON_EARTH=1, COUNTRY=2,
        // CITY=3, SUBDIVISION=6.
        assert_eq!(
            vector(Region::Country(CountryRegion { iso_code: "US".into() }), 2, 1),
            "3c0a463d570efa6355d140a222ad7cd6e7c70937142d78edcafc7221b50e1abb",
            "country + INSIDE"
        );
        assert_eq!(
            vector(city(), 3, 2),
            "e67ec33b5d20aefc4ffd2ca7ae4166fbb60b4e04265162c071a4253b161ed1bc",
            "city + OUTSIDE (geometry digest)"
        );
        assert_eq!(
            vector(Region::Earth(EarthRegion { max_altitude_meters: 10000.0 }), 1, 3),
            "abb238fce0313c9d063550dca7224fe5c0bd6576583ec172a0d2c86dd699d7fe",
            "earth + INDETERMINATE (max_altitude)"
        );
        assert_eq!(
            vector(Region::Subdivision(SubdivisionRegion { iso_code: "US-CA".into() }), 6, 1),
            "123a9b77dd50ee247862329f9e8bd00222239f72825afa05c5a605d71f89a5dd",
            "subdivision + INSIDE (level ≠ region_type)"
        );
        assert_eq!(
            vector(Region::Country(CountryRegion { iso_code: "US".into() }), 2, 0),
            "4977943b31f37b6cc4ed530f08d7d45efa71b2ff65083556695c9fb2ccbc185a",
            "country + UNSPECIFIED (verdict ordinal 0)"
        );
    }

    /// FULL-PIPELINE v2: a complete signed proof carrying a v2 semanticFields
    /// stage + a populated `location_verdict` verifies end-to-end through
    /// `verify()` — the exact shape of the on-device v2 e2e. Stages sign like the
    /// SDK (iOS raw ECDSA over `stage_message`); the semanticFields stage's
    /// data_hash is `SHA256(semantic_preimage_v2)`.
    #[test]
    fn full_v2_proof_verifies_end_to_end() {
        use crate::navigate::{
            proof_region::Region, CityRegion, DeviceIntegrityVerdict, ProofRegion, ZkProofData,
        };
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};

        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let vk = *sk.verifying_key();
        let ts = 1_700_000_000_000i64;
        let sign_stage = |name: &str, data: &[u8], prev: Option<Vec<u8>>| -> StageAttestation {
            let st = StageAttestation {
                stage: name.into(),
                timestamp_ms: ts,
                data_hash: sha256(data).to_vec(),
                signature: vec![],
                previous_hash: prev,
            };
            let sig: Signature = sk.sign(&stage_message(&st));
            StageAttestation { signature: sig.to_bytes().to_vec(), ..st }
        };

        let commitment = vec![0xC0u8; 32];
        let nullifier = vec![0x1Au8; 32];
        let zk = vec![0x5Au8; 8];

        // Proof fields first — the v2 preimage is computed from these.
        let mut proof = LocationProof {
            id: "v2-dryrun".into(),
            spoofing_verdict: 1,
            level: 3, // CITY
            claimed_region: Some(ProofRegion {
                region: Some(Region::City(CityRegion {
                    name: "Springfield".into(),
                    center_lat: 39.7817,
                    center_lon: -89.6501,
                    radius_meters: 5000.0,
                })),
            }),
            zk_proof: Some(ZkProofData { proof_bytes: zk.clone(), ..Default::default() }),
            position_commitment: commitment.clone(),
            nullifier: nullifier.clone(),
            timestamp_ms: ts,
            location_verdict: 2, // OUTSIDE
            device_attestation: Some(DeviceAttestation {
                integrity_verdict: Some(DeviceIntegrityVerdict { status: 3, ..Default::default() }),
                ..Default::default()
            }),
            platform: "ios".into(),
            ..Default::default()
        };

        let v2_preimage = semantic_preimage_v2(&proof);
        let s0 = sign_stage("spoofDetection", b"verdict", None);
        let s1 = sign_stage("commitment", &commitment, Some(s0.data_hash.clone()));
        let s2 = sign_stage("nullifier", &nullifier, Some(s1.data_hash.clone()));
        let s3 = sign_stage("zkProof", &zk, Some(s2.data_hash.clone()));
        let s4 = sign_stage("semanticFields", &v2_preimage, Some(s3.data_hash.clone()));
        let mut concat = Vec::new();
        for s in [&s0, &s1, &s2, &s3, &s4] {
            concat.extend_from_slice(&s.signature);
        }
        let asm = sign_stage("proofAssembly", &concat, Some(s4.data_hash.clone()));
        proof.stage_attestations = vec![s0, s1, s2, s3, s4, asm];

        // Dev-only: `OCTET_EMIT_V2=<dir> cargo test full_v2_proof...` writes the
        // synthetic v2 proof + its pubkey so the CLI can be dry-run against it.
        if let Ok(dir) = std::env::var("OCTET_EMIT_V2") {
            use prost::Message;
            std::fs::write(format!("{dir}/v2-proof.bin"), proof.encode_to_vec()).unwrap();
            std::fs::write(format!("{dir}/v2-pubkey.sec1"), vk.to_sec1_bytes()).unwrap();
        }

        let opts = VerifyOptions {
            now_ms: ts,
            max_age_s: i64::MAX / 2,
            hardware_pubkey: Some(&vk),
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
        let report = verify(&proof, &opts);
        let st = |n: &str| report.checks.iter().find(|c| c.name == n).map(|c| c.status);

        assert_eq!(st("stage-signatures"), Some(Status::Pass), "stages must verify");
        assert_eq!(st("semantic-binding"), Some(Status::Pass), "v2 semantic binding must PASS");
        assert!(report.is_semantically_bound(), "v2 binds city geometry");
        assert_eq!(report.location_verdict(), Some(SignedLocationVerdict::Outside));
        assert!(report.is_authentic(), "a full v2 proof must be authentic");
        assert!(report.is_valid());
        let detail = report
            .checks
            .iter()
            .find(|c| c.name == "semantic-binding")
            .map(|c| c.detail.clone())
            .unwrap_or_default();
        assert!(detail.contains("octet-semantic-binding-v2"), "v2 detail: {detail}");
    }

    /// A proof with no semanticFields stage → NOT-CHECKED, never a pass.
    #[test]
    fn semantic_binding_not_checked_without_stage() {
        let mut proof = proof_with_semantic_stage(1, 2, "US", vec![0xC0; 16]);
        proof.stage_attestations.retain(|s| s.stage != SEMANTIC_FIELDS_STAGE);
        assert_eq!(semantic_status(&proof), Status::NotChecked);
    }

    /// Schema-v2 flip: with `require_schema_v2` armed, a proof lacking the
    /// `semanticFields` stage FAILs instead of NOT-CHECKED — while a proof that
    /// *does* carry a valid stage still PASSes regardless of the flag. Disarmed
    /// (the default) preserves the back-compat NOT-CHECKED, so pre-schema-v2
    /// golden vectors keep verifying.
    #[test]
    fn require_schema_v2_makes_semantic_binding_mandatory() {
        let mut no_stage = proof_with_semantic_stage(1, 2, "US", vec![0xC0; 16]);
        no_stage.stage_attestations.retain(|s| s.stage != SEMANTIC_FIELDS_STAGE);

        let status = |proof: &LocationProof, armed: bool| {
            let mut r = Report::new();
            r.add_semantic_binding(proof, armed);
            status_of(&r, "semantic-binding")
        };

        // Absent stage: disarmed → NOT-CHECKED (back-compat); armed → FAIL.
        assert_eq!(status(&no_stage, false), Status::NotChecked);
        assert_eq!(status(&no_stage, true), Status::Fail);

        // A validly-bound proof PASSes whether or not the flip is armed.
        let bound = proof_with_semantic_stage(1, 2, "US", vec![0xC0; 16]);
        assert_eq!(status(&bound, false), Status::Pass);
        assert_eq!(status(&bound, true), Status::Pass);
    }

    /// Geometric regions are bound via their canonical digest — a matching
    /// semanticFields stage PASSes; tampering a cell id FAILs.
    #[test]
    fn semantic_binding_passes_for_geometric_region() {
        use crate::navigate::H3PolygonSet;
        let mut proof = LocationProof {
            spoofing_verdict: 3,
            level: 3,
            position_commitment: vec![0x01; 16],
            claimed_region: Some(ProofRegion {
                region: Some(Region::H3PolygonSet(H3PolygonSet { cell_ids: vec![5, 3, 9, 1] })),
            }),
            ..Default::default()
        };
        let preimage = semantic_preimage(&proof);
        proof.stage_attestations.push(StageAttestation {
            stage: SEMANTIC_FIELDS_STAGE.to_string(),
            timestamp_ms: 1,
            data_hash: sha256(&preimage).to_vec(),
            signature: vec![],
            previous_hash: None,
        });
        assert_eq!(semantic_status(&proof), Status::Pass);

        let mut tampered = proof.clone();
        if let Some(Region::H3PolygonSet(h)) = tampered.claimed_region.as_mut().and_then(|r| r.region.as_mut()) {
            h.cell_ids.push(99);
        }
        assert_eq!(semantic_status(&tampered), Status::Fail);
    }

    /// Byte-exact cross-platform anchor: the h3 digest must equal the SDK's
    /// golden vector for the same cell ids — proving the unsigned sort + u64-BE +
    /// SHA256 match both platforms.
    #[test]
    fn h3_digest_matches_sdk_golden() {
        use crate::navigate::H3PolygonSet;
        let h = H3PolygonSet {
            cell_ids: vec![0x8528347bfffffff, 0x85283447fffffff, 0x85283473fffffff], // unsorted
        };
        let want: Vec<u8> = (0.."1e624617081f14bf0851f0fa38be06c633c8a5e95fe4837c2c633139a1fe3b92".len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&"1e624617081f14bf0851f0fa38be06c633c8a5e95fe4837c2c633139a1fe3b92"[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(h3_digest(&h), want, "h3 digest must match the SDK cross-platform golden");
    }

    /// SECURITY (issue): an armed `--expect-region` must fail closed. For
    /// every region type with no string identifier — and for a proof with no
    /// region at all — the result is `Fail`, never `NotChecked` (which
    /// `is_valid()` ignores, so the armed policy would fail open). Also covers
    /// the typed form and the closed untyped-namespace collision.
    #[test]
    fn expect_region_fails_closed_and_types_the_comparison() {
        use crate::navigate::{
            proof_region::Region, BoundingBox3DRegion, CityRegion, CountryRegion, EarthRegion,
            EllipseRegion, H3PolygonSet, ProofRegion, SubdivisionRegion,
        };

        fn proof_with(region: Option<Region>) -> LocationProof {
            LocationProof {
                claimed_region: region.map(|r| ProofRegion { region: Some(r) }),
                ..Default::default()
            }
        }
        fn status(p: &LocationProof, want: &str) -> Status {
            match_expected_region(p, want, &region_label(p)).0
        }

        let subdivision =
            proof_with(Some(Region::Subdivision(SubdivisionRegion { iso_code: "US-CA".into() })));
        let country = proof_with(Some(Region::Country(CountryRegion { iso_code: "US".into() })));
        let city = proof_with(Some(Region::City(CityRegion { name: "US-CA".into(), ..Default::default() })));
        let earth = proof_with(Some(Region::Earth(EarthRegion::default())));
        let ellipse = proof_with(Some(Region::Ellipse(EllipseRegion::default())));
        let h3 = proof_with(Some(Region::H3PolygonSet(H3PolygonSet { cell_ids: vec![1] })));
        let bbox = proof_with(Some(Region::BoundingBox3d(BoundingBox3DRegion::default())));
        let none = proof_with(None);

        // Named regions still match — bare (case-insensitive) and typed.
        assert_eq!(status(&subdivision, "US-CA"), Status::Pass);
        assert_eq!(status(&subdivision, "us-ca"), Status::Pass);
        assert_eq!(status(&subdivision, "subdivision:US-CA"), Status::Pass);
        assert_eq!(status(&country, "US"), Status::Pass);
        assert_eq!(status(&country, "country:us"), Status::Pass);
        assert_eq!(status(&city, "city:US-CA"), Status::Pass);

        // Wrong value, or right value with the wrong type, FAIL.
        assert_eq!(status(&subdivision, "FR-75"), Status::Fail);
        assert_eq!(status(&subdivision, "country:US-CA"), Status::Fail);

        // The untyped-namespace collision is closed: a city named "us-ca" no
        // longer satisfies the bare country/subdivision alias.
        assert_eq!(status(&city, "US-CA"), Status::Fail);

        // Fail closed for every identifier-less region (all four geometric
        // variants: earth/ellipse/h3/bbox) and for no region.
        for (p, kind) in [
            (&earth, "earth"),
            (&ellipse, "ellipse"),
            (&h3, "h3"),
            (&bbox, "bounding_box_3d"),
            (&none, "<no region>"),
        ] {
            assert_eq!(status(p, "US-CA"), Status::Fail, "{kind} must FAIL, not NOT-CHECKED");
        }

        // An empty typed value never matches (even a malformed empty-iso proof).
        let empty_country = proof_with(Some(Region::Country(CountryRegion { iso_code: String::new() })));
        assert_eq!(status(&empty_country, "country:"), Status::Fail);

        // Structural guarantee: an armed expectation is never NotChecked.
        for p in [&subdivision, &country, &city, &earth, &ellipse, &h3, &bbox, &none] {
            assert_ne!(status(p, "US-CA"), Status::NotChecked);
        }
    }

    ///: `--expect-region-contains` positively asserts a *geometric* region by
    /// point containment — the capability `--expect-region` (name match) can't
    /// provide. Geometric types are evaluated with pure math; regions with no
    /// embedded geometry (named country/subdivision, and h3 without the `h3` feature)
    /// FAIL rather than pass, per's unevaluable-⇒-not-satisfied rule.
    #[test]
    fn region_contains_evaluates_geometric_regions() {
        use crate::navigate::{
            proof_region::Region, BoundingBox3DRegion, CityRegion, CountryRegion, EarthRegion,
            EllipseRegion, H3PolygonSet, LatLon, ProofRegion, SubdivisionRegion,
        };
        let proof = |region: Region| LocationProof {
            claimed_region: Some(ProofRegion { region: Some(region) }),
            ..Default::default()
        };
        let st = |r: Region, lat: f64, lon: f64| region_contains(&proof(r), lat, lon, None).0;
        let (sf_lat, sf_lon) = (37.7749, -122.4194); // San Francisco
        let (ny_lat, ny_lon) = (40.7128, -74.0060); // New York (far away)

        // earth contains anything.
        assert_eq!(st(Region::Earth(EarthRegion { max_altitude_meters: 10_000.0 }), ny_lat, ny_lon), Status::Pass);

        // city disc: 5 km radius about SF.
        let city = || Region::City(CityRegion {
            name: "SF".into(), center_lat: sf_lat, center_lon: sf_lon, radius_meters: 5_000.0,
        });
        assert_eq!(st(city(), 37.78, -122.42), Status::Pass); // ~1 km away → inside
        assert_eq!(st(city(), ny_lat, ny_lon), Status::Fail); // NY → outside

        // bbox around SF.
        let bbox = || Region::BoundingBox3d(BoundingBox3DRegion {
            min_latitude: 37.7, max_latitude: 37.8, min_longitude: -122.5, max_longitude: -122.4,
            min_altitude: 0.0, max_altitude: 1_000.0,
        });
        assert_eq!(st(bbox(), sf_lat, sf_lon), Status::Pass);
        assert_eq!(st(bbox(), ny_lat, ny_lon), Status::Fail);

        // ellipse: semi-major 3 km (north, heading 0), semi-minor 1 km (east).
        let ellipse = || Region::Ellipse(EllipseRegion {
            center: Some(LatLon { latitude: sf_lat, longitude: sf_lon }),
            semi_major_m: 3_000.0, semi_minor_m: 1_000.0, heading_deg: 0.0,
        });
        assert_eq!(st(ellipse(), sf_lat + 0.018, sf_lon), Status::Pass); // ~2 km N < 3 km major
        assert_eq!(st(ellipse(), sf_lat, sf_lon + 0.023), Status::Fail); // ~2 km E > 1 km minor

        // degenerate ellipse (non-positive axis) → FAIL.
        let degen = Region::Ellipse(EllipseRegion {
            center: Some(LatLon { latitude: sf_lat, longitude: sf_lon }),
            semi_major_m: 0.0, semi_minor_m: 0.0, heading_deg: 0.0,
        });
        assert_eq!(st(degen, sf_lat, sf_lon), Status::Fail);

        // No embedded geometry → FAIL (use --expect-region for named regions).
        assert_eq!(st(Region::Country(CountryRegion { iso_code: "US".into() }), sf_lat, sf_lon), Status::Fail);
        assert_eq!(st(Region::Subdivision(SubdivisionRegion { iso_code: "US-CA".into() }), sf_lat, sf_lon), Status::Fail);

        // h3: FAIL on the lean build (no H3 library), and FAIL with `h3` too,
        // because this res-5 cell does not contain SF (SF is in 0x85283083fffffff).
        // The positive cases are the reference vectors in tests/h3_containment.rs.
        assert_eq!(st(Region::H3PolygonSet(H3PolygonSet { cell_ids: vec![0x8528347bfffffff] }), sf_lat, sf_lon), Status::Fail);
        #[cfg(feature = "h3")]
        assert_eq!(st(Region::H3PolygonSet(H3PolygonSet { cell_ids: vec![0x85283083fffffff] }), sf_lat, sf_lon), Status::Pass);

        // No region at all → FAIL.
        let no_region = LocationProof { claimed_region: None, ..Default::default() };
        assert_eq!(region_contains(&no_region, sf_lat, sf_lon, None).0, Status::Fail);
    }

    ///: `--expect-region-type` is a positive type assertion — the
    /// counterpart to `--expect-region`, which can only *reject* an
    /// identifier-less region. Each variant PASSes its own type (case-
    /// insensitive) and FAILs any other; no region FAILs; unarmed emits nothing.
    #[test]
    fn expect_region_type_positively_asserts_each_variant() {
        use crate::navigate::{
            proof_region::Region, BoundingBox3DRegion, CityRegion, CountryRegion, EarthRegion,
            EllipseRegion, H3PolygonSet, ProofRegion, SubdivisionRegion,
        };

        fn proof_with(region: Option<Region>) -> LocationProof {
            LocationProof {
                claimed_region: region.map(|r| ProofRegion { region: Some(r) }),
                ..Default::default()
            }
        }
        fn opts(want_ty: Option<&str>) -> VerifyOptions<'_> {
            VerifyOptions {
                now_ms: 0,
                max_age_s: i64::MAX / 2,
                hardware_pubkey: None,
                hw_key_source: "test",
                expect_region: None,
                expect_region_type: want_ty,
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
            }
        }
        fn type_status(p: &LocationProof, want_ty: &str) -> Option<Status> {
            verify(p, &opts(Some(want_ty)))
                .checks
                .into_iter()
                .find(|c| c.name == "region-type")
                .map(|c| c.status)
        }

        let cases = [
            ("earth", proof_with(Some(Region::Earth(EarthRegion::default())))),
            ("country", proof_with(Some(Region::Country(CountryRegion { iso_code: "US".into() })))),
            ("subdivision", proof_with(Some(Region::Subdivision(SubdivisionRegion { iso_code: "US-CA".into() })))),
            ("city", proof_with(Some(Region::City(CityRegion { name: "SF".into(), ..Default::default() })))),
            ("ellipse", proof_with(Some(Region::Ellipse(EllipseRegion::default())))),
            ("h3", proof_with(Some(Region::H3PolygonSet(H3PolygonSet { cell_ids: vec![1] })))),
            ("bbox", proof_with(Some(Region::BoundingBox3d(BoundingBox3DRegion::default())))),
        ];

        for (tag, proof) in &cases {
            assert_eq!(type_status(proof, tag), Some(Status::Pass), "{tag} should match its own type");
            assert_eq!(type_status(proof, &tag.to_uppercase()), Some(Status::Pass), "{tag} case-insensitive");
            for (other, _) in &cases {
                if other != tag {
                    assert_eq!(
                        type_status(proof, other),
                        Some(Status::Fail),
                        "{tag} must FAIL an armed --expect-region-type {other}"
                    );
                }
            }
        }

        // No region → FAIL (fail closed).
        assert_eq!(type_status(&proof_with(None), "earth"), Some(Status::Fail));
        // Unarmed → the region-type check is simply absent.
        assert!(verify(&cases[0].1, &opts(None)).checks.iter().all(|c| c.name != "region-type"));
        // Known-type predicate (drives the CLI usage-error path).
        assert!(is_known_region_type("EARTH") && is_known_region_type("bbox"));
        assert!(!is_known_region_type("province"));
    }

    ///: `--expect-region-contains` end-to-end through `verify()` — it adds a
    /// `region-contains` check and drives `region_asserted()`, and is absent when
    /// unarmed.
    #[test]
    fn expect_region_contains_wires_through_verify_and_region_asserted() {
        use crate::navigate::{proof_region::Region, CityRegion, ProofRegion};
        let city = LocationProof {
            claimed_region: Some(ProofRegion {
                region: Some(Region::City(CityRegion {
                    name: "SF".into(),
                    center_lat: 37.7749,
                    center_lon: -122.4194,
                    radius_meters: 5_000.0,
                })),
            }),
            ..Default::default()
        };
        let opts = |contains: Option<(f64, f64)>| VerifyOptions {
            now_ms: 0,
            max_age_s: i64::MAX / 2,
            hardware_pubkey: None,
            hw_key_source: "test",
            expect_region: None,
            expect_region_type: None,
            expect_region_contains: contains,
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

        // Point inside → region-contains PASS and the region is asserted.
        let inside = verify(&city, &opts(Some((37.78, -122.42))));
        assert_eq!(
            inside.checks.iter().find(|c| c.name == "region-contains").map(|c| c.status),
            Some(Status::Pass)
        );
        assert!(inside.region_asserted());

        // Point outside → region-contains FAIL and the region is not asserted.
        let outside = verify(&city, &opts(Some((40.7128, -74.0060))));
        assert_eq!(
            outside.checks.iter().find(|c| c.name == "region-contains").map(|c| c.status),
            Some(Status::Fail)
        );
        assert!(!outside.region_asserted());

        // Unarmed → no region-contains check, and nothing asserted.
        let unarmed = verify(&city, &opts(None));
        assert!(unarmed.checks.iter().all(|c| c.name != "region-contains"));
        assert!(!unarmed.region_asserted());
    }

    /// Independently re-derive the session-binding stage hash:
    /// `SHA256("octet-session-binding-v1" ‖ u32_be(len) ‖ nonce)`. Hand-written
    /// here (not via `session::`) so it doubles as a cross-check of that framing.
    fn session_data_hash(nonce: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(b"octet-session-binding-v1");
        m.extend_from_slice(&(nonce.len() as u32).to_be_bytes());
        m.extend_from_slice(nonce);
        sha256(&m).to_vec()
    }

    /// `verify()` threads `VerifyOptions.session_nonce` into the report: absent →
    /// NOT-CHECKED, matching nonce → PASS, wrong nonce → FAIL.
    #[test]
    fn verify_wires_session_binding_check() {
        let nonce = b"login-42";
        let proof = LocationProof {
            stage_attestations: vec![StageAttestation {
                stage: "sessionBinding".into(),
                timestamp_ms: 1,
                data_hash: session_data_hash(nonce),
                signature: vec![],
                previous_hash: None,
            }],
            ..Default::default()
        };
        let run = |sn: Option<&[u8]>| {
            verify(&proof, &VerifyOptions {
                now_ms: 1, max_age_s: 300, hardware_pubkey: None,
                hw_key_source: "test", expect_region: None, expect_region_type: None, expect_region_contains: None, expect_region_contains_height_m: None, session_nonce: sn,
                require_session_binding: false, require_schema_v2: false, require_attestation: false, allow_unbound_app_attest: false, require_verdict: None, validation_window: None, require_private_claims: false, require_verified_boot: false, android_revocations: None,
            })
        };
        assert_eq!(status_of(&run(None), "session-binding"), Status::NotChecked);
        assert_eq!(status_of(&run(Some(nonce)), "session-binding"), Status::Pass);
        assert_eq!(status_of(&run(Some(b"wrong")), "session-binding"), Status::Fail);
    }

    /// Freshness keys on the `proofAssembly` stage BY NAME, not the last stage —
    /// a stage appended after `proofAssembly` must not shift the freshness time.
    #[test]
    fn freshness_keys_on_proof_assembly_by_name() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let now = 1_700_000_000_000i64;
        let mut proof = build_proof(&sk, now - 100_000); // proofAssembly ~100 s old → fresh
        proof.stage_attestations.push(StageAttestation {
            stage: "trailing".into(),
            timestamp_ms: now + 10_000_000, // far future; would flip freshness if used
            data_hash: vec![0u8; 32],
            signature: vec![],
            previous_hash: None,
        });
        let r = verify(&proof, &VerifyOptions {
            now_ms: now, max_age_s: 300, hardware_pubkey: None,
            hw_key_source: "test", expect_region: None, expect_region_type: None, expect_region_contains: None, expect_region_contains_height_m: None, session_nonce: None,
            require_session_binding: false, require_schema_v2: false, require_attestation: false, allow_unbound_app_attest: false, require_verdict: None, validation_window: None, require_private_claims: false, require_verified_boot: false, android_revocations: None,
        });
        // Uses proofAssembly's timestamp (fresh), not the trailing stage's.
        assert_eq!(status_of(&r, "freshness"), Status::Pass);
    }
}
