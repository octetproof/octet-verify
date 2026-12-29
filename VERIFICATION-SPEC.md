# Octet Proof Verification Spec

This is the public contract `octet-verify` implements: the exact bytes that are
signed, the algorithms, and what a verifier can and cannot conclude. It is
derived from the SDK's proof-generation code, and contains **only** information
needed to *verify* a proof — no spoof-detection logic, signal weights, or
verdict thresholds. A signing *format* is not a secret (Kerckhoffs's principle);
the security of a proof rests on private keys that never leave the device.

`spec_version: 1`. When the signing layouts below change, this number is bumped
and a golden test vector for the prior version is retained forever.

---

## 1. Keys

| Key | Type | Signs | Where the public key is |
|---|---|---|---|
| Hardware attestation key | EC P-256 (secp256r1), ECDSA-SHA256 | every stage attestation | `device_attestation.certificate_chain[0]` |
| Device signer key | Ed25519 | the transport envelope | enrolled out-of-band (pairing) |

The hardware key lives in Android Keystore (StrongBox/TEE) or the iOS Secure
Enclave. `certificate_chain[0]` is a raw SEC1 point on iOS and an X.509 leaf
certificate on Android (the P-256 point sits in its SubjectPublicKeyInfo).

ECDSA signatures are **DER-encoded on Android** and **raw 64-byte `r‖s` on
iOS**; the encoding is selected by the `LocationProof.platform` field
(`"android"` / `"ios"`).

### 1.1 Hardware attestation (feature `appattest`)

A default build trusts only the key the proof *carries* (§5). Built with
`--features appattest`, the verifier additionally establishes — **offline** —
that the signing key is genuine secure hardware, on both platforms:

- **iOS — App Attest** (the `app-attest` check). The App Attest evidence is
  verified to Apple's App Attest root, **embedded in the binary** (no network
  call): chain, nonce, app/team identifiers, and the attested public key. An
  expected app/team identity is supplied via `--app-attest-config`. iOS carries a
  raw Secure Enclave key in `certificate_chain[0]` (not an X.509 chain), so the
  Android-style `attestation-root` line is `NOT-CHECKED` on iOS — App Attest is
  the iOS hardware root, and the two are told apart by key *shape*, not the
  editable `platform` field.

  The App Attest key can't sign the proof itself, so the live assertion must
  commit to the Secure Enclave key that does: its `clientDataHash` is
  `SHA256(nonce ‖ certificate_chain[0])`. Otherwise a genuine
  `(nonce, assertion)` pair could be replayed under any other key. An assertion
  in the legacy form `SHA256(nonce)`, from SDKs before 2.0.0, FAILs `app-attest`,
  and so does an assertion with no signing key to bind to. To verify proofs
  archived from those SDKs, `--allow-unbound-app-attest`
  (`VerifyOptions::allow_unbound_app_attest`) accepts the legacy form as a WARN:
  the assertion is genuine but unbound, so the proof is valid but not attested.
  `--require-attestation` overrides it. The one-time enrolment bundle's
  assertion is always in the legacy form, which is expected.
- **Android — key attestation** (the `attestation-root` check). The
  `device_attestation.certificate_chain` is validated leaf → … → an embedded,
  fingerprint-pinned Google hardware-attestation root (both the RSA-4096 root and
  the ECDSA P-384 root effective 2026-02-01); the leaf's Key Attestation extension
  must carry the expected key-generation challenge and a TEE / StrongBox security
  level. This flips the `attestation-root` line to a real Pass/Fail.
- On either platform the resolved hardware key then verifies
  `device_attestation.signature` (the field-2 device signature), turning that
  NOT-CHECKED line into a real Pass/Fail.
- **Android — boot state and revocation** (the `root-of-trust` and `revocation`
  checks). Read from the chain only when `attestation-root` PASSed, so the chain
  is genuine and attests the key that signed this proof.
  - `root-of-trust`: PASS when the leaf's `teeEnforced` RootOfTrust says
    `verifiedBootState = Verified` and `deviceLocked = true`. Anything else, a
    chain without a RootOfTrust included, is a WARN naming what the chain says:
    the device may be rooted or run a modified OS, but the proof is still
    authentic. `--require-verified-boot` (`VerifyOptions::require_verified_boot`)
    makes it a FAIL, and then also FAILs a proof whose chain did not verify or
    that carries none, unless it is an iOS proof whose `app-attest` PASSed (Apple
    attests no boot state; the line is NOT-CHECKED there).
  - `revocation`: with Google's revocation list
    (`https://android.googleapis.com/attestation/status`), given as
    `--android-status <file|https-url>` (`VerifyOptions::android_revocations`),
    FAIL when any certificate in the chain is listed, whatever its status
    (`REVOKED` or `SUSPENDED`), else PASS. Without a list it is NOT-CHECKED. The
    verifier does not fetch the list itself unless given a URL, and never caches
    it; a list that cannot be read or parsed is an error, not an empty list.
  - Both run in the attestation layer. A bare `verify()` given either option
    FAILs the line rather than ignore it, as does a CLI run with
    `--skip-hardware-attestation` or without the feature.

All of this is delegated to the public `octet-attest-verify` crate rather than
duplicated here. Absent the feature, these checks are NOT-CHECKED;
`--skip-hardware-attestation` scopes an `appattest` build back to core
verification. Revocation needs the caller to supply Google's list — see §5.

---

## 2. Stage attestation chain

A proof carries `repeated StageAttestation stage_attestations`. Each stage is
signed by the hardware key over:

```
m = stage_utf8 || data_hash || timestamp_ms_be || previous_hash
sig = ECDSA-P256-SHA256(hardware_key, m)
```

- `data_hash = SHA-256(stage_data)`, 32 bytes (the wire `data_hash` field).
- `timestamp_ms` is the 8-byte millisecond timestamp, **big-endian** on both
  platforms.
- `previous_hash` is appended **only when present**. The first stage signs
  without it — it is *not* zero-filled.
- ECDSA `S` may be high or low: Android (SunEC) emits non-normalized
  signatures, iOS (CryptoKit) emits low-S. Both are valid; the verifier
  normalizes `S` before checking.

**Linkage.** The first stage carries no `previous_hash`; every later stage's
`previous_hash` equals the **previous stage's `data_hash`**. Timestamps are
non-decreasing.

**To verify a stage signature** the verifier needs only the wire
`StageAttestation` fields — never the stage's preimage data. So this spec does
not, and need not, describe how each stage's `data_hash` preimage is built
inside the SDK.

**Assembly.** The final stage is `proofAssembly`; its `data_hash` equals
`SHA-256(` concatenation of every prior stage's `signature` `)`. This binds the
whole chain into one value.

**Field binding.** Three stages' preimages *are* visible wire fields, so the
verifier re-derives and checks them:

| stage name   | `data_hash` must equal      |
|--------------|------------------------------|
| `commitment` | `SHA-256(position_commitment)` |
| `nullifier`  | `SHA-256(nullifier)`         |
| `zkProof`    | `SHA-256(zk_proof.proof_bytes)` |

**Platform-agnostic by design.** As of v1.0.0 both platforms emit the same
stage set (including `deviceAttestation`). The verifier does not rely on that:
the rules above (linkage, assembly, field binding) hold for any stage set, so it
never assumes a fixed stage count or order and MUST NOT hard-code either
platform's stage list.

### 2.1 Semantic-field binding (`semanticFields` stage)

The three bindings above cover opaque blobs (commitment / nullifier / ZK). The
human-meaningful fields — the spoofing verdict, claimed region, trust level,
device-integrity status, and the position commitment — are bound by a dedicated
`semanticFields` stage whose `data_hash` is `SHA-256` over a canonical preimage:

```
preimage = DOMAIN_TAG || verdict || level || integrity || region || commitment
```

The fields are length-prefixed and concatenated in a fixed order under a
domain-separation tag, so the byte layout is unambiguous and shared verbatim with
the SDK (cross-checked against the SDK's golden vector). The region component
covers the region **identity** for every region type, and the full **geometry**
for ellipse / H3 cell set / bounding box (each folds every scalar into a stable
digest, so an edited polygon is caught too). Editing a bound field after signing
changes the preimage, so the re-derived hash no longer matches the signed stage
and the proof is rejected.

**v1 coverage gap.** Under preimage v1, a `CityRegion`'s `center_lat` /
`center_lon` / `radius_meters` and an `EarthRegion`'s `max_altitude_meters` are
**not** in the preimage — only the city *name* / the earth *tag* are. Editing
those geometry fields is therefore NOT detected. To avoid overclaiming, a
matched city/earth `semanticFields` stage is reported `WARN` (not `PASS`) and
`Report::is_semantically_bound()` returns `false` for it, so a consumer that
trusts city coordinates fails closed. Binding city/earth geometry is the later
`octet-semantic-binding-v2` pass (verifier + both SDK signers, in lockstep).

A proof carrying no `semanticFields` stage reports NOT-CHECKED for this binding.

**Versions.** The verifier re-derives the preimage under each version it knows,
newest first (v4, v3, v2, v1), and accepts the one whose hash the stage signed.
v2 adds the city/earth geometry and the signed `location_verdict`; v3 appends the
queried region (`query_region`, field 18).

**v4: the committed licence.** v4 appends the licence the SDK was activated for,
`committed_license_id` (field 21), so a proof can't be presented under another
licence:

```
preimage_v4 = "octet-semantic-binding-v4"
            || preimage_v3[len("octet-semantic-binding-v3"):]   // the v3 body, verbatim
            || u32be(len(lid)) || lid
```

`lid` is the licence id as UTF-8: a canonical lowercase hyphenated UUID
(`8-4-4-4-12` over `[0-9a-f]`, 36 bytes), byte-identical to the licence a
decision is made under. The rules:

- A proof bound under v4 must carry a canonical `lid`. An empty, uppercase,
  unhyphenated or otherwise non-canonical one FAILs. Nothing is normalised.
- A non-empty field 21 on a proof bound only under v1–v3 FAILs: those preimages
  sign no licence, so it was added after signing.
- Removing or editing field 21 on a v4 proof breaks the v4 hash, and v3 can't
  match either (different domain and bytes): the proof FAILs, it does not fall
  back to an older version.
- Field 21 is singular on the wire (check 10). Bytes that are not valid UTF-8
  fail to decode (exit 2).

On a v4 PASS the report exposes the licence (`Report::committed_license()`,
`committed_license` in `--json`). It is `None` for v1–v3 proofs and for any
binding that did not pass. A consumer compares it byte for byte with the licence
it decides under; `--expect-license <uuid>` does this on the CLI and FAILs when
the proof commits to another licence or to none. Golden vectors are in
`test-vectors/semantic-binding-v4/`.

### 2.1a S2 cell sets (region tag 8)

A `cell_set` region (`ProofRegion` field 8, `S2CellSet{repeated fixed64
cell_ids = 1}`) is a union of [S2](https://s2geometry.io) cells at mixed levels,
each a standard 64-bit S2 `CellId`.

**Canonical form.** The set must be exactly its own S2 normalisation, so one
region has one encoding:

- non-empty, and at most 16,384 cells;
- every id valid: face (`id >> 61`) below 6, and the lowest set bit at an even
  position (level 0–30);
- sorted ascending (unsigned) and pairwise disjoint, so no cell lies inside
  another;
- no 4 children of one cell left unmerged.

A `cell-set` check reports it: PASS when canonical, FAIL otherwise. The verifier
never normalises a set itself.

**Digest.** The region's 32-byte id, used both in the semantic preimage and as
a `query_region` id (`region_type` 8):

```
SHA256( "octet-region-cellset-v1" || u32be(n) || u64be(cell_id) for each of the n cells, in order )
```

No new semantic-binding version is needed: v1, v2 and v3 key the region by its
type, and tag 8 adds one arm.

**Containment** (`--expect-region-contains`, every build). The point maps to its
S2 leaf cell (the quadratic projection and the Hilbert curve, as in the reference
library), and it is inside iff that leaf lies in some cell's leaf range: a binary
search over the canonical list. A non-canonical set, or a non-finite point,
FAILs. `sin` and `cos` are not correctly rounded, so another implementation may
put a point within about 1e-15 of a cell edge in the neighbouring leaf. This
verifier uses the same pure-Rust `libm` on every target, and its answer is the
authoritative one for such points. The step from the unit vector onward is exact.

A verifier older than tag 8 sees a `cell_set` proof as having no region. Its
semantic binding then fails, so the proof is rejected, never wrongly accepted.

**Cell-set answers** (`query_region` type 8). The device answers a cell-set query
with `location_verdict`, computed on its exact position and accuracy by the
cell-set verdict rule (`test-vectors/s2-region/`, section `cellset_verdict`). The
position is never committed, so a verifier cannot recompute the answer. It
checks what it can:

- **Shape** (`query-region`): a present type-8 query has a 32-byte id and a signed
  verdict, or FAILs.
- **The right set** (`query-region-match`, `--expect-query-region cellset:…`): the
  relying party's canonical set has the bound digest. The set is never
  normalised.
- **Consistency** (`cellset-consistency`, after a cellset match): one-sided. The
  position lies in the claim, so a claim wholly outside the set FAILs a signed
  INSIDE, and a claim wholly inside it FAILs a signed OUTSIDE; INDETERMINATE never
  does. A disc or ellipse claim is compared as its circumscribed disc (radius
  `semi_major_m` on a sphere of 6,371,000 m), a decision within the edge margin
  counting as undecided; a cell-set claim is compared exactly. A claim with no
  geometry (country, subdivision, earth, city) is NOT-CHECKED.
- **Tier** (`verdict-tier`): labelled as a disc answer is.

Golden vectors from the reference Go library are in `test-vectors/s2-region/`.

### 2.1b S2 voxel sets (region tag 9)

A `voxel_set` region (`ProofRegion` field 9, `S2VoxelSet{repeated S2Voxel
voxels = 1}`) is a 3D region: S2 cells, each with one or more height intervals.
An entry `S2Voxel{fixed64 cell_id = 1; uint32 f_zoom = 2; sint64 f_min = 3;
sint64 f_max = 4}` covers the cell × the half-open interval

```
[ f_min · b, (f_max + 1) · b )  metres,   b = 2^(25 − f_zoom)
```

of **WGS84 ellipsoidal height**, with `0 ≤ f_zoom ≤ 32` and
`−2^f_zoom ≤ f_min ≤ f_max ≤ 2^f_zoom − 1`. The bins are Spatial ID's, but
Spatial ID's `f` is orthometric: an imported Spatial ID is converted to
ellipsoidal height before it becomes an entry, never copied across.

In zoom-32 bins, an entry's bounds are, defined by multiplication (not a shift,
so a negative `f_min` reads the same in every language):

```
lo = f_min · 2^(32 − f_zoom)          hi = (f_max + 1) · 2^(32 − f_zoom)      (i64)
```

**Canonical form.** A voxel set is canonical iff:

1. it is non-empty, has at most 16,384 entries, and every `cell_id` is valid;
2. each interval is at its coarsest zoom: not (`f_zoom > 0`, `f_min` even and
   `f_max` odd);
3. entries are sorted by `(cell_id unsigned, lo)`;
4. entries of one cell neither overlap nor touch: `next.lo > prev.hi`;
5. distinct cells are pairwise disjoint;
6. no 4 children of one cell have identical entry lists (compared as
   `(f_zoom, f_min, f_max)` sequences);
7. at least one entry is not full-height (`lo = −2^32, hi = 2^32`); a set that
   covers all heights everywhere is sent as a `cell_set`.

Rules 5 and 6 make the cells the maximal S2 cells over which the height set is
constant, and rules 2–4 make each cell's intervals maximal, each at the one zoom
that writes it, so a region has one spelling. A `voxel-set` check reports it:
PASS when canonical, FAIL otherwise. The verifier never normalises.

**Digest** (`region_type` 9, also the `query_region` id):

```
SHA256( "octet-region-voxelset-v1" || u32be(n)
        || { u64be(cell_id) || u32be(f_zoom) || i64be(f_min) || i64be(f_max) } for each entry, in order )
```

**Containment** needs a point and a height `h` (WGS84 ellipsoidal metres,
`--expect-region-contains <lat>,<lon>,<h>`). It is inside iff the point's leaf
lies in a listed cell and `floor(h · 2^(f_zoom − 25))` lies in `[f_min, f_max]`
for one of that cell's entries. No height, a height that is NaN or has
`|h| ≥ 2^25`, or a non-canonical set FAILs. For other region types the height is
ignored.

As with tag 8, a verifier older than tag 9 sees no region, and the proof fails
its semantic binding.

### 2.1c Location uncertainty (`uncertaintyFields` stage)

A highres proof may carry `LocationProof.uncertainty` (field 20): the
estimator's statistical region (`nominal_region`, an ellipse, H3 set or 3D box),
its nominal coverage, an optional vertical interval, the calibration status and
profile hash, an optional protection failure risk, and the estimate time. It is
signed by an `uncertaintyFields` stage whose `data_hash` is
`SHA256(preimage)`:

```
"octet-uncertainty-binding-v1"
‖ u32be(region case: 4 ellipse | 5 H3 | 6 3D box) ‖ u32be(32) ‖ region_digest
‖ u32be(nominal_coverage_ppm)
‖ u32be(1) ‖ f64be(center) ‖ f64be(below) ‖ f64be(above) ‖ u32be(coverage_ppm)   — or u32be(0) without a vertical interval
‖ u32be(len(profile)) ‖ profile
‖ u32be(calibration_status)
‖ u32be(1) ‖ u32be(protection_failure_risk_ppm)                                — or u32be(0) without a risk
‖ i64be(estimate_timestamp_ms)
```

`region_digest` is SHA-256 over an ellipse's centre lat, lon, semi-major,
semi-minor and heading (f64be); an H3 set's cell ids sorted unsigned (u64be); or
a box's min/max latitude, longitude and altitude (f64be). A value the SDK would
refuse to sign has no preimage: coverage or risk above 1,000,000 ppm, a profile
that isn't 32 bytes, a calibration status that disagrees with the profile, the
coverage or the risk, an unspecified status, or an out-of-range region.

The `uncertainty-binding` check PASSes when the field matches exactly one
`uncertaintyFields` stage. It FAILs when the field has no stage, the stage has
no field (stripped), there is more than one stage, the value has no preimage, or
the hash differs. A proof with neither reports nothing. An early highres build
carried the uncertainty at tag 18, which is `query_region` here; such a proof
fails to decode.

### 2.1d Claim privacy (`claim-privacy`)

From SDK 4.0.0 a city, disc or box claim is built on a fixed latitude/longitude
grid instead of being centred on the device. A level-`L` cell has step `2^-L`
degrees, and its centre is `((i + 0.5)/2^L, (j + 0.5)/2^L)` for integers `i` in
`[−90·2^L, 90·2^L − 1]` and `j` in `[−180·2^L, 180·2^L − 1]`. The verifier
recognises the snapped form from the claim alone. A claim is **SNAPPED** when:

- **city:** `name == "auto"`, `radius_meters == 50000`, and the centre is a
  level-2 cell centre;
- **disc** (`EllipseRegion`): `semi_major_m == semi_minor_m`, `heading_deg` is
  bit-equal to `+0.0`, the centre is a cell centre at exactly one level `L` in
  3…12, and `R − ρ_L` is on the accuracy ladder {10, 20, 50, 100, 200, 500,
  1000, 2000, 5000, 10000, 20000, 50000, 100000} m;
- **box** (`BoundingBox3DRegion`): the four horizontal bounds are multiples of
  `2^-12`° and both altitude bounds are multiples of 64 m.

`ρ_L` is the largest distance from a level-`L` cell centre to any point in the
cell, rounded up to whole metres plus 1 m. It is a pinned table, never
recomputed:

| L | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `ρ_L` (m) | 19658 | 9830 | 4916 | 2459 | 1230 | 616 | 309 | 155 | 78 | 40 | 21 |

Every test is exact: scaling by a power of two and subtracting 0.5 are exact in
binary64, so there is no tolerance. A city, disc or box claim that is not
snapped is **LEGACY**: centred on the device, from an earlier SDK, so it
discloses the device's position. A raw position lands on a grid centre with
probability about zero.

The `claim-privacy` check PASSes on SNAPPED and WARNs on LEGACY, because a legacy
proof is still authentic. With `require_private_claims` (CLI
`--require-private-claims`) LEGACY FAILs. Country, subdivision, earth, H3 and S2
claims are not centred on the device and get no line. The report exposes the
result as `Report::claim_privacy()` (`claim_privacy` and, for a snapped disc,
`grid_level` in `--json`).

**Field 20.** The uncertainty's `nominal_region` (§2.1c) is checked on the same
line. From SDK 4.0.0 it is an ellipse with **no centre** (axes and heading only):
the claim says where, field 20 only the shape. A centre, or any other shape,
discloses the position: WARN, or FAIL with `require_private_claims`. A proof bound
under semantic-binding v4 comes only from SDK 4.0.0 or later, so on such a proof
a centred or non-ellipse field 20 FAILs whatever the options. That also rules out
the uncertainty binding's one ambiguity: it hashes an unset centre as (0, 0), so
an explicit (0, 0) would otherwise hash the same.

This is about disclosure, not authenticity. The claim's geometry is covered by
the semantic binding (v2 and later bind city geometry; ellipse and box geometry
is digested in every version), so editing a legacy claim into snapped form
breaks the binding. Read the result together with `semantically_bound`. The
verifier can't check that a snapped claim contains the device, whose position is
only committed. Golden vectors are in `test-vectors/claim-privacy/`.

### 2.2 Caller metadata (`callerMetadata` stage)

An integrator can bind its own content (text, images, documents) into a proof.
The device signs only **digests** of that content, in a `callerMetadata` stage
(placed after `sessionBinding`, before `semanticFields`) whose `data_hash` is
`SHA-256` over:

```
preimage = "octet-caller-metadata-v1"            (raw ASCII, no length prefix)
         ‖ u32_be(entry_count)
         ‖ for each entry, in the caller's order:
             u32_be(len(key)) ‖ key
           ‖ u32_be(len(contentType)) ‖ contentType
           ‖ u64_be(size)
           ‖ u32_be(32) ‖ entry_digest

entry_digest = SHA-256(salt ‖ value)    salt is 0, 16 or 32 bytes; size = len(value)
```

The salt is not in the preimage: `entry_digest` commits to it, and the signed
`size` fixes where the salt ends and the value begins. `key` and `contentType`
are compared byte for byte (no Unicode normalisation, no case folding), entry
order is significant, and the encoding is injective. The stage proves *this
attested device asserted this content*; it does not prove the content is
authentic or unedited.

**Limits** (enforced on the device and again here; a breach is
`MANIFEST_INVALID`, never a truncation): 1 to 16 entries; unique keys of 1 to 64
bytes; a contentType of 1 to 127 bytes that is an RFC 6838 `type/subtype`
(restricted-name characters, no parameters); a salt of 0, 16 or 32 bytes; a
preimage of at most 16 KiB.

**Inputs.** The stage holds only a hash, so the presenter hands over a manifest
listing every entry in preimage order (`--caller-manifest`, needs `--features
caller-metadata`):

```json
{"v":1,"entries":[{"key":"note","contentType":"text/plain","size":11,"salt":"","sha256":"<hex entry_digest>"}]}
```

plus, per key, the content itself (`--content <key>=<file>`, streamed with
bounded memory) or nothing, in which case the entry is accepted on its digest
alone.

The salt in each entry comes from **the app that made the proof**: the SDK
salts every item by default with a random 32-byte salt, returns it to the app,
and never puts it in the proof. Only that app (or whoever it hands the
manifest to) can supply it, so a content check on a salted entry needs the
app's manifest; field 19 alone cannot provide it. An empty salt means the app
opted out of salting.

A caller that reads the content itself, such as a browser page with a file
too large to hold in memory, hashes it in chunks with
`caller_metadata::EntryHasher` (seeded with the entry's salt) and passes the
result as `Content::Hashed`; it counts as content. Only bytes the caller read
itself may be passed this way: a digest handed over by someone else is what
the manifest already carries, and accepting it as content would prove
nothing. A relying party can require content for some keys (`--require-content
<key>`) or all (`--require-content-all`), and require the stage itself
(`--require-caller-metadata`). In the library the inputs go to
`caller_metadata::check_caller_metadata`, separate from `VerifyOptions`; append
the result with `Report::add_caller_metadata`.

**Results** (check `caller-metadata`; worst state wins):

| Result | When |
|---|---|
| `PASS` | The manifest recomputes the stage hash, and every entry presented as content is exactly `size` bytes with `SHA-256(salt ‖ value)` equal to its `entry_digest`. The detail counts entries matched by content and by digest. |
| `FAIL` `CONTENT_MISMATCH` | A value is not `size` bytes or does not match its `entry_digest` (a wrong salt included); the manifest does not recompute the stage hash; content was presented for a proof with no `callerMetadata` stage; or content is required for a key the proof does not commit. |
| `FAIL` `MANIFEST_INVALID` | The manifest is malformed, has an unknown field or a `v` other than 1, breaks a limit, repeats a key, or content was supplied for a key it does not list. |
| `WARN` `CONTENT_UNRESOLVED` | An entry is unresolved: its content was referenced but can't be read, or it was required and not presented. The report is **INCONCLUSIVE** (exit 3), never VALID. |
| `FAIL` | `--require-caller-metadata` (or required content) and the proof has no `callerMetadata` stage. |
| `NOT-CHECKED` | The proof has no `callerMetadata` stage and nothing was presented (it asserts no content), or it has one and no manifest was presented. |

An entry offered as digest only is not unresolved. Any FAIL makes the proof
INVALID; otherwise an unresolved entry makes it INCONCLUSIVE.
`Report::content_resolved()` reports the latter, and `Report::is_authentic()`
requires it. Removing the stage is already caught by `stage-chain` and
`chain-assembly`. Verifiers that predate this check treat the stage as an
ordinary signed stage, so such proofs keep verifying there without a content
check.

The golden vectors in `test-vectors/caller-metadata/` pin the preimage, the
limits and every result above; the SDKs test against the same file.

**Readable manifest (`LocationProof` field 19).** A proof may also list its
committed entries itself:

```proto
CallerManifest caller_manifest = 19;            // in LocationProof

message CallerManifest      { repeated CallerManifestEntry entries = 1; }   // preimage order
message CallerManifestEntry {
  string key = 1;  string content_type = 2;  uint64 size = 3;
  bytes sha256 = 4;                             // entry_digest, 32 bytes
  string locator = 5;                           // optional hint; empty = none
}
```

It carries digests only: no salt and no value. Field 19 is not signed. Because
the salt is not in the preimage, the stage hash recomputes from field 19 alone,
and `verify` adds a **`caller-manifest`** line whenever the proof carries it (no
line otherwise, so other reports are unchanged):

| Result | When |
|---|---|
| `PASS` | Field 19's entries pass the limits above and recompute the `callerMetadata` stage hash. `Report::caller_manifest()` and the JSON `caller_manifest` then expose it. |
| `FAIL` `MANIFEST_MISMATCH` | The hash differs; field 19 is present but the stage is not; or a presenter manifest differs from field 19 in key, contentType, size or digest (count and order included). |
| `FAIL` `MANIFEST_INVALID` | An entry breaks a limit, repeats a key, or has a `sha256` that is not 32 bytes. |

A presenter manifest handed over for such a proof must agree with field 19:
otherwise `caller-metadata` is also `FAIL` `MANIFEST_MISMATCH`, before any
content is looked at. Checking content still needs the presenter's manifest,
since only it carries the salts, which come from the app that made the proof.

`locator` is outside the preimage, so anyone holding the proof could change it.
It never affects a result; the detail shows it as a hint. When a locator is
longer than 256 bytes, or is a URL carrying a query string or userinfo (the
shape of a pre-signed URL or credential), a separate **`caller-manifest-locator`**
`WARN` says so. That WARN does not make content unresolved. A second copy of
field 19 on the wire is refused by `wire-format`, since protobuf would merge the
two lists. The vectors for field 19 are in
`test-vectors/caller-metadata/field19.json`.

---

## 3. Transport signature (optional)

For session/continuous delivery a proof is wrapped:

```
ContinuousProofEnvelope { bytes proof_bytes; bytes proof_signature; }
```

`proof_signature = Ed25519(device_signer_key, proof_bytes)` over the exact
serialized `LocationProof`. Verifying it against the enrolled Ed25519 public key
binds the entire proof — every visible field — to the device identity. This is
the strongest authenticity signal the verifier offers and the only one that does
not depend on trusting the proof-embedded hardware key.

### 3.1 Replay-control binding

In backend-fetch and `--envelope` modes the surrounding envelope may surface
per-proof replay-control values — an upload nonce, the nullifier, and the signed
timestamp — alongside the proof. These are convenience surfaces and the backend
is untrusted (§7), so the verifier does not take them on faith: it confirms each
one matches what the proof *signed* (the nonce against the proof's upload-stage
hash, the nullifier against the signed `nullifier` field, the timestamp against
the signed stage timestamp). A value the backend altered fails the check; an
envelope that carries none reports NOT-CHECKED.

---

## 4. Verification recipe

1. Decode `LocationProof` (or unwrap `ContinuousProofEnvelope`).
2. **Freshness:** judge age against the **signed** stage timestamp — the
   `proofAssembly` stage's `timestamp_ms` (looked up by name), not the unbound
   top-level `LocationProof.timestamp_ms`, which carries no signature and is
   freely editable. Reject if older than the window (default 300 s) or more than
   a small skew into the future; a top-level `timestamp_ms` more than 1 s from
   the signed stage time is surfaced as a warning (`timestamp-binding`). The
   device-key signature (`DeviceAttestation.signature`, field 2) does sign
   `timestamp_ms`, which the SDK reads when it starts building the proof, before
   the `proofAssembly` stage is signed. So when field 2 verifies, a
   `timestamp_ms` up to 30 s before the stage time passes, and only a longer lead,
   or a `timestamp_ms` after the stage time, stays a warning. To verify an old proof, judge it at a validation time or window
   instead of the current time (§4.1).
3. **Replay (presence only):** assert `nullifier` is non-zero — i.e. a replay
   token is *present*. This is **not** a cross-proof uniqueness guarantee: a
   stateless verifier cannot prove a token was never used elsewhere.
   Authoritative uniqueness is enforced **server-side at ingest**, where the
   cross-proof state lives. `--nullifier-store` adds a best-effort,
   single-process local "seen before?" check (a flat hex file); it is not atomic
   across concurrent invocations and is not the authoritative defense.
4. **Stage linkage** (§2).
5. **Stage signatures:** verify every stage `sig` against the hardware key,
   with the platform's encoding (§1).
6. **Assembly:** `proofAssembly.data_hash == SHA-256(concat prior sigs)` (§2).
7. **Field binding:** the three checks in §2. A field that is *present* but bound
   by no stage **fails** — the verifier will not vouch for an unverifiable value.
8. **Semantic-field binding:** if a `semanticFields` stage is present, re-derive
   the canonical semantic preimage (§2.1) and check it against the stage hash, so
   a post-sign edit of the verdict / region / level / integrity / commitment (and,
   from v3 and v4, the queried region and the committed licence) is rejected.
   Absent → NOT-CHECKED.
9. **Replay-control binding:** if the envelope carries `replay_control`, confirm
   the surfaced nonce / nullifier / timestamp match what the proof signed (§3.1).
   Absent → NOT-CHECKED.
10. **Wire-format:** reject a proof that smuggles a duplicate of a non-repeated
    top-level field (a last-wins parser-differential guard).
11. **Region:** report `claimed_region` / `level`; optionally assert expected.
    For a city, disc or box claim, `claim-privacy` reports whether it discloses
    the device position (§2.1d).
12. **Transport signature** (§3), when an envelope and Ed25519 key are supplied.
13. **Hardware attestation** (feature `appattest`), all offline (§1.1):
    `attestation-root` validates the **Android** chain to an embedded Google root
    (iOS, carrying a raw Secure Enclave key, is NOT-CHECKED here); `app-attest`
    validates **iOS** App Attest to Apple's embedded root, by signature only
    (`app-attest-validity` NOT-CHECKED, or dated over a caller-given window, §4.1); and
    `device-attestation-sig` verifies the field-2 device signature on both. All
    NOT-CHECKED on a default build or under `--skip-hardware-attestation`.

Any failure rejects the proof. Checks that are deliberately skipped (§5) are
reported as NOT-CHECKED — never silently treated as passes.

### 4.1 Historical verification (validation time)

Two checks depend on time: `freshness` and, under `appattest`, `attestation-root`
(each certificate in an Android key-attestation chain has a validity period). By
default both are judged at the current time. Certificates in a key-attestation
chain can be valid for only days, so an archived Android proof judged today FAILs
`attestation-root` and `freshness` although nothing about it changed.

The verifier can judge both at a point or an interval established from outside
evidence instead:

| Input | CLI | Library | Effect |
|---|---|---|---|
| Validation instant | `--at <time>` | `VerifyOptions::now_ms` | `freshness` and `attestation-root` are judged at that instant, with the usual `--max-age-seconds` window. |
| Validation window | `--window <from>/<to>` | `VerifyOptions::validation_window` | `freshness` PASSes when the signed `proofAssembly` time lies inside `[from, to]` (60 s skew at each end), and `--max-age-seconds` does not apply. `attestation-root` PASSes only when the chain is valid at both bounds. |

A time is RFC 3339 (`2026-07-29T11:42:21Z`, optional fractional seconds, `Z` or a
`±HH:MM` offset) or an integer number of Unix milliseconds. `--at` and `--window`
are mutually exclusive, and both apply in backend fetch mode (§7).

A window states when the proof can have been signed: no earlier than `from`, no
later than `to`. Typical evidence is the time a server issued the upload nonce
the proof embeds (lower bound) and a trusted timestamp over the stored proof
(upper bound). A certificate validity period is a single interval, so a chain
valid at both bounds was valid at every instant between them, including the
moment the proof was signed. A FAIL names the bound it failed at.

The verdict is only as good as the window. A window taken from the proof's own
signed time proves nothing, because the device chose that time. Use bounds that
come from independent evidence, and record which evidence they came from next to
the verdict.

`app-attest` (iOS) is verified by signature only, in every mode. The App Attest
leaf certificate is valid for about 3 days from attestation, and the attestation
usually happens at enrolment, long before the proof, so judging its dates at the
proof's time would reject almost every assertion-only proof. The verifier
therefore does not check App Attest validity dates on its own. Every
`app-attest` PASS comes with an `app-attest-validity` NOT-CHECKED line that says
so. Checking those dates at the attestation's own time needs a trusted record of
when the attestation happened, which a proof does not carry.

A caller that has such a record can supply it with
`--app-attest-window <lower|leaf>/<upper>` (library: `appattest_validity_check`
with an `AppAttestWindow`, then `set_app_attest_validity`). The upper bound is a
time the caller trusts the attestation object existed by, for example when the
object was anchored; the lower bound defaults to the leaf's own `notBefore`. The
window applies to the object the verified key came from: the proof's own object,
or the enrolment bundle's. `app-attest-validity` then PASSes when the leaf, the
intermediate and the Apple root are all valid at both bounds and FAILs otherwise
(naming the bound), which makes the proof INVALID. As with `--window`, the
verdict is only as good as the times: the verifier takes them as given, and the
detail line says so. Android
`attestation-root` chains are date-checked: at the current time by default, at
`--at`, or at both bounds of `--window`.

### 4.2 Crypto policy (`--accept-alg`, `--deny-alg`, `--min-binding-version`)

A verifier can refuse signature algorithms, and semantic bindings older than a
given version, without a new release. Off by default: with no policy there are
no extra lines and every result is as described above.

- **Algorithm names.** `ecdsa-p256-sha256`, `ecdsa-p256-sha384`,
  `ecdsa-p384-sha256`, `ecdsa-p384-sha384`, `rsa-pkcs1v15-sha256`,
  `rsa-pkcs1v15-sha384`, `ed25519`. They are the same names
  `octet-attest-verify` uses, in its `[algorithms]` config section too. An
  unknown name is a usage error (exit 2).
- **What counts as used.** Only signatures that verified:
  - the device's stage signatures (`ecdsa-p256-sha256`, `stage-signatures` PASS);
  - the transport envelope (`ed25519`, `ed25519-transport` PASS);
  - with `appattest`, every link of a verified Android chain, from the leaf up to
    the Google root, or App Attest's fixed set (`ecdsa-p384-sha384`,
    `ecdsa-p384-sha256`, `ecdsa-p256-sha256`) once `app-attest` PASSed.
- **`algorithm-policy`.** `--deny-alg <names>` refuses those algorithms;
  `--accept-alg <names>` accepts only those (both comma-separated and
  repeatable; a denied name is refused even when accepted). FAIL names the first
  refused algorithm the proof was verified with; PASS lists the algorithms used.
  Google's RSA root is the only RSA anchor, so denying the RSA names refuses
  every chain through it, which today includes most older Android devices.
- **`binding-version`.** `--min-binding-version <1-4>`: FAIL when the proof's
  `semanticFields` stage matched an older `octet-semantic-binding` version, or
  no version (a tampered field, or no stage); else PASS. Repeated, the highest
  minimum applies.
- **Library.** `Report::signature_algorithms()`, `Report::binding_version()` and
  `verify::crypto_policy_checks(&report, &CryptoPolicy)`, called after every
  layer has run; `BrowserReport::signature_algorithms()` for browser verdicts.
- **From the environment.** `OCTET_VERIFY_DENY_ALG`, `OCTET_VERIFY_ACCEPT_ALG`
  and `OCTET_VERIFY_MIN_BINDING_VERSION` are read like the flags, on every
  subcommand that takes them, so a deployment sets the policy once. The flags
  add to them: a deny from either refuses, the accept lists merge, and the
  highest minimum wins. Unset or empty means not set; an invalid value is a
  usage error (exit 2).
- **Built-in refusals.** A release can refuse an algorithm by default (when one
  breaks); no setting lifts that, and `algorithm-policy` then appears on every
  run. Today the built-in list is empty.
- `browser-verdict` and `tlog` take `--accept-alg` and `--deny-alg` too: the
  verdict JWS (EdDSA = `ed25519`, ES256 = `ecdsa-p256-sha256`), the root manifest
  (`ecdsa-p256-sha256`), the session link and the log's notes and cosignatures
  (`ed25519`).

---

## 5. Out of scope / conditional (reported as NOT-CHECKED)

- **Hardware-key authenticity on a default build.** Without `--features appattest`
  the verifier does not establish that the signing key is genuine device hardware:
  a passing stage chain proves the proof is internally consistent and signed by
  the key it *carries*. Under the feature this is established — App Attest (iOS)
  or the Google-rooted key-attestation chain (Android), §1.1 — so it is
  conditional, not unconditionally out of scope.
- **App Attest certificate validity dates.** The App Attest chain is verified to
  Apple's root by signature, but its validity dates are not checked unless the
  caller supplies a trusted window (§4.1). Without one, every `app-attest` PASS is
  followed by an `app-attest-validity` NOT-CHECKED line.
- **`device_attestation.signature`.** The field-2 device signature is verified
  under `--features appattest` on both platforms (the per-proof binding is
  cross-platform); NOT-CHECKED on a default build.
- **Revocation without a list.** Google's certificate status list
  (`https://android.googleapis.com/attestation/status`) is consulted only when the
  caller supplies it (§1.1), so without one an Android key revoked *after*
  issuance is not detected and `revocation` is NOT-CHECKED. The list is today's:
  checking an old proof against it reports keys revoked since.
- **Verdict / region / level / integrity / commitment binding.** Now checked via
  the `semanticFields` stage when the proof carries one (§2.1); a proof predating
  that stage reports NOT-CHECKED.
- **ZK proof.** The current backend is a placeholder; the ZK layer contributes
  no assurance until real circuits and a bundled verifier ship.

---

## 6. Wire schema

The vendored, public-safe subset of the proof schema lives in `proto/octet/`:
the `LocationProof` message and what it needs to decode, plus only the verdict
enum and the transport envelope. The SDK's internal detection types are not
vendored, and a few internal-only fields are dropped or genericized — but every
field's wire number and type is unchanged, so decoding is byte-for-byte exact.
Drift against the SDK's upstream schema is guarded in the SDK monorepo's CI, so
this vendored subset stays wire-compatible.

---

## 7. Backend fetch mode (`--features net`)

The `fetch`, `watch`, and `range` subcommands retrieve proofs from the Octet
proof ingestion API instead of a local file. They are compiled only with
`--features net`; the default build has no networking or JSON dependency, so the
crypto path the public is asked to trust stays minimal.

**The backend is untrusted — this is the load-bearing rule.** The backend is
transport + index only. This verifier treats every API response as nothing more
than "here are some bytes":

1. It base64-decodes `proof_bytes_b64` and runs the **identical** §4 pipeline it
   runs for a local file, against the kid registry embedded in this binary.
2. No backend-supplied field — `ingested_at`, `created_at`, `platform`,
   `proof_schema` — ever contributes to a verdict. Such fields are echoed only
   as explicitly-labelled untrusted display metadata.
3. The uploaded payload is a bare `octet.proof.LocationProof` (no transport
   envelope), so the §3 transport-signature check does not apply in this mode.
4. **Re-fetch consistency (invariant 4).** A `refetch-consistency` check records
   `sha256(proof_bytes)` per `proof_id`. Within a run, and across runs when
   `--seen-store <file>` is given, a `proof_id` that returns *different* bytes
   than first seen is a hard FAIL — the backend substituted bytes. `watch`
   re-prints a proof only when its bytes change; `range` exits non-zero if any
   proof (including a substitution) fails.

The trust anchor is the embedded kid registry, updated only via verifier
releases — never by anything the backend says. Auth is a scoped
`proof_upload_token` minted from the activation bearer (`--token`); it is
re-minted reactively on a 401 and proactively before its 24h TTL. Plain `http://`
is refused except for LAN-dev hosts: `localhost`, or a literal IPv4 address in
127.0.0.0/8, 10.0.0.0/8 or 192.168.0.0/16 (a DNS name such as `10.evil.com` is
refused, as is any URL with userinfo), so a downgraded production URL fails loud
rather than shipping a bearer token in the clear. Redirects are not followed: a
3xx is an error. The Play Integrity decode URL (`--integrity-decode-url`) follows
the same rules.

---

## 8. Machine-readable output (`--json`)

`--json` emits one JSON object per proof (newline-delimited / JSONL for
`range` and `watch`). The fields an automated consumer must understand:

| Field | Meaning |
|---|---|
| `valid` | **Authenticity** — `true` only if the proof was *not rejected*, its stage signatures were cryptographically verified, **and** no caller content was left unresolved (§2.2). This is the bit to gate on. It is `false` for a proof whose signatures were `NOT-CHECKED` (e.g. no hardware key available), even though no check actively failed. |
| `signatures_verified` | The cryptographic bit on its own: `true` iff the `stage-signatures` check passed. |
| `verdict` | Tri-state string: `"VALID"`, `"INCONCLUSIVE (signatures not verified)"`, `"INCONCLUSIVE (content unresolved)"`, or `"INVALID"`. Lets a careful consumer distinguish "unverified" from "rejected". |
| `checks` | The full per-check array (`name` / `status` / `detail`). |
| `claim_privacy` | `"snapped"`, `"legacy"` or `"not_applicable"`: whether the claimed region discloses the device position (§2.1d). `grid_level` is the level of a snapped disc, else `null`. |

**`valid` is authenticity, not structural validity.** A structurally-sound proof
whose signatures were never checked reports `valid: false` / `verdict:
"INCONCLUSIVE …"` — it must never be treated as authentic. (The human-readable
output already reflects this with the `INCONCLUSIVE` headline; the JSON `valid`
field was aligned to it so a consumer keying on `valid` cannot be misled.)

### Exit codes

The process exit code is tri-state and authenticity-gated — `INCONCLUSIVE` is
never `0`, so `octet-verify … && deploy` cannot accept an unverified proof:

| Code | Meaning |
|---|---|
| `0` | **Authentic** — not rejected and signatures cryptographically verified (`VALID`). |
| `1` | **Invalid** — a check actively failed (`INVALID`). |
| `2` | Usage / IO / decode / backend error. |
| `3` | **Inconclusive** — structurally valid but signatures not verified (`INCONCLUSIVE`, e.g. no hardware key), or caller content unresolved (§2.2). |

For `range` / `watch`, the code reflects the worst proof observed: any `1` → `1`,
else any `3` → `3`, else `0`. Both the exit code and the JSON `valid` field are
safe authenticity gates for automation.

---

## 9. Browser verdict profile (`browser-verdict`, `--features browser`)

A separate profile from the `LocationProof` verifier above. It verifies the octet
browser product's **signed verdict token** and the session chain inside it,
against octet's published keys. It is verification only: it does not judge
whether the browser's signals were true.

```
octet-verify browser-verdict <verdict-token> [--jwks <url|file> | --archive]
    [--challenge <token> [--challenge-jwks <url|file>]] [--edge-log <line|@file>]
    [--roots <file>] [--manifest <url|file>] [--manifest-seq-store <file>]
    [--min-manifest-seq <n>] [--accept-provisional] [--revision-store <file>]
    [--now <unix-seconds>] [--json]
```

A URL needs `--features net`; a JWKS file works offline. A fetched URL must be
`https://` (plain `http://` only to a LAN-dev IP, as in §7), and redirects are not
followed: the JWKS and manifest are trust material, so they must not be
swappable in transit. The library entry point
is `browser::verify_browser_verdict`, or `browser::verify_browser_verdict_with`
to pass a `v=4` or `v=5` session's revisions (§9.2a).

### 9.1 Inputs

| Input | Required | Source |
|---|---|---|
| Verdict token | yes | the compact JWS octet returned beside the verdict |
| Verdict JWKS | yes | live: `https://geo.octetproof.com/.well-known/browser-verdict-jwks.json`; archive (every key octet has signed with, for a stored token whose key has rotated): `…/browser-verdict-jwks-archive.json` |
| Challenge token | no | the PASETO v4.public token the partner kept from `POST /v1/challenge` |
| Challenge JWKS | with the challenge | `…/.well-known/browser-challenge-jwks.json` |
| Edge log line | no | `{"octetChain":{"sid","env","s2","kid","ts"}}`, logged by the partner's edge. The raw line is accepted as the edge writes it, log prefix included (e.g. `2026/10/02 12:28:09 {"octetChain":…}`): the JSON starts at the first `{`. |

A key whose `octet_purpose` is set must match its use (`browser-verdict` or
`browser-challenge`), so a challenge key never verifies a verdict. Two keys with
the same `kid` are refused.

### 9.2 Checks

Each check reports `VERIFIED`, `FAILED`, `NOT-CHECKED`, `WARN` (the root
manifest, §9.3, a `v=4` or `v=5` verdict that is not final, §9.2a, and a `v=5`
location that is not `clean`, §9.2b), or `ATTESTED`
(5 below).
The verdict passes when no check FAILED and `verdict-jws` VERIFIED. If
`verdict-jws` fails, every other check is NOT-CHECKED and the claims are not
reported.

1. **`verdict-jws`.** `typ` is `octet-browser-verdict+jwt;v=1`, `v=2`, `v=3`,
   `v=4` or `v=5` (the suffix versions the claim set; `v=4` is §9.2a, `v=5` is
   §9.2b). The key is the one the header `kid`
   names, and the `alg` must match it: `ES256` with an EC P-256 key (signature
   is IEEE P1363 raw `r‖s`, 64 bytes, not DER) or `EdDSA` with an OKP Ed25519
   key. Any other pairing is refused, as is a header `alg` that differs from the
   JWK's `alg`. The signature covers the ASCII `b64url(header).b64url(claims)`.
   `iss` is `octet-browser`.
   - **`key-validity`** (archive keys). When the key carries `octet_not_before`,
     the verdict `iat` must lie within `octet_not_before … octet_not_after`
     (±60 s; no `octet_not_after` for the current key). A key with
     `octet_status: "revoked"` fails any token with `iat ≥ octet_revoked_at`.
     A live key carries no window: NOT-CHECKED.
   - **`verdict-expiry`.** VERIFIED while `now ≤ exp + 60 s`. An expired token
     is NOT-CHECKED, not FAILED: a stored record is expected to be expired, but
     a live decision should refuse it. `exp < iat` FAILS.
2. **`chain-root`** (`v=3`). Recompute `chain_root` from the signed `chain`
   claim and compare. Every digest is decoded to its 32 raw bytes:

   ```
   chain_root = base64url_nopad(SHA-256(
       "octet-browser-chain-v1"            UTF-8, no terminator
     ‖ s0                                  32 bytes
     ‖ u32be(len(reports))
     ‖ for each report, in order:
         s1.bundle                         32 bytes
       ‖ u64be(s1.t)                       the S1 signing time, ms (≤ 2^53 − 1)
       ‖ s1.sig                            32 bytes
       ‖ env                               32 bytes
       ‖ s2.h, or 32 zero bytes when the report has no s2
     ‖ rcpt, or 32 zero bytes when absent   once, after the reports
   ))
   ```

   `chain.v` must be `1`. A `v=3` token without `chain` and `chain_root` FAILS.
   `v=1` and `v=2` tokens carry no chain: NOT-CHECKED, along with checks 3–5.
3. **`session-link`** (with the challenge token).
   - `base64url(SHA-256(UTF-8 challenge token)) == chain.s0`;
   - the challenge verifies as PASETO `v4.public`: Ed25519 over
     `PAE("v4.public.", m, footer, "")`, the footer is `{"kid"}` naming a key in
     the challenge JWKS, and there is no implicit assertion;
   - its claims have `typ == "octet-browser-challenge"`, `v == 1`, and a
     `sessionRef` equal to the verdict's;
   - the verdict `iat` lies within `[challenge iat, challenge exp + 60 s]`.

   The challenge's `lid` (the licence) is reported. A challenge without its JWKS
   is NOT-CHECKED.
4. **`edge-link`** (with the edge log line). Some report `i` has
   `env == reports[i].env`, `s2 == reports[i].s2.h` and
   `kid == reports[i].s2.kid`.
5. **Attested links.** `s1-device-signature` (octet verified the device's S1
   signature over each `s1.bundle`) and `anchor-receipts` (the receipts behind
   `rcpt`, which name the user's IP) are reported as **ATTESTED**, meaning
   "attested by octet". A third party cannot re-check them, so they are never
   VERIFIED.

### 9.2a The early verdict (`v=4`)

A licence opted in to the early verdict gets `v=4` tokens: the same keys, JWKS,
archive, root manifest and alg rules as `v=3`, and every `v=3` claim. A session
sends two reports under one challenge, layer 1 and then layer 2, and octet keeps
one verdict per `sessionRef` with revisions. Three claims say which revision a
token is:

| Claim | Rule |
|---|---|
| `stage` | `"provisional"` (judged on layer 1 alone) or `"final"`; required |
| `revision` | an integer of 1 or more, counting up within one `sessionRef`; required |
| `incomplete` | absent, or `true` on a `final` token: layer 2 never arrived, so octet closed the session with the provisional verdict's fields |

**`verdict-stage`** (`v=4`; `v=5` when it carries any of these claims, §9.2b;
also any `v=1`–`v=3` token carrying one of them, which FAILS). It FAILS when:

- `stage` or `revision` is missing or invalid, or `incomplete` is anything but
  absent or `true` on a `final` token;
- a provisional or incomplete-final token's `chain.reports` has other than one
  entry (it commits to layer 1 only), or a full final's has other than one or
  two (one complete report, or layer 1 then layer 2);
- a provisional or incomplete-final token's `confidence` is above 0.7, the cap
  octet applies to a verdict judged on layer 1 alone;
- with the session's state (`BrowserVerdictOptions::prior`), its `revision` is
  lower than one already accepted, or the session already has a different
  `final` (a session has at most one).

Otherwise it is VERIFIED for a `final` token that is not `incomplete`, and **WARN**
for a provisional or incomplete-final one. The chain check is unchanged.

**Acting on it.** `BrowserReport::is_final()` is true for a `v=1`–`v=3` token, a
`v=5` token without these claims, and a `v=4` or `v=5` `final` that is not
`incomplete`. `passes_gate(accept_provisional)`
is `is_valid()` and, unless the caller accepts a provisional verdict, `is_final()`.
A provisional verdict is fine for showing a page, not for a gated action (a
deposit, a withdrawal, a KYC or geofencing gate); an incomplete final is no
stronger. `stage()`, `revision()` and `incomplete()` report the claims.

**Revisions.** The verifier is stateless. The caller keeps, per `sessionRef`,
the highest accepted `revision` and the `final` one (`SessionRevisions`), passes
it in, and stores `next_revisions()` after each valid token. A higher revision
replaces a lower one; the exact numbers carry no other meaning. The CLI keeps it
in `--revision-store <file>`, a JSON object keyed by `sessionRef`, written only
after a valid token.

### 9.2b The device's position (`v=5`)

A session whose partner asked octet for the device's position gets `v=5` tokens:
every `v=3` claim, plus `location` when the browser gave a position. A licence
on the early verdict too gets `v=5` tokens that also carry `stage`, `revision`
and `incomplete`, with the `v=4` rules (§9.2a); without the early verdict a
`v=5` token carries none of the three.

| `location` field | Rule |
|---|---|
| `check` | required: `"clean"` (octet's location checks found nothing against the position), `"flagged"` (octet does not trust the position), `"unchecked"` (octet could not check it) or `"pending"` (a provisional revision, before the rest of the read) |
| `lat`, `lon` | degrees, `lat` in [-90, 90] and `lon` in [-180, 180], rounded by octet to 5 decimal places |
| `accuracyM` | the accuracy radius, an integer of 1 or more, in metres |

With `clean`, `lat`, `lon` and `accuracyM` are all present. With any other
`check` the token carries `check` alone: octet returns coordinates only once its
checks have run and found nothing against them.

**`verdict-location`** (`v=5`; also any other version carrying `location`, which
FAILS). It FAILS when `location` is not an object, `check` is missing or not
one of the four values, a `clean` location lacks a coordinate, any other
location carries one, a value is out of range or of the wrong type, or `check` is
`pending` on a token whose `stage` is not `provisional`. Otherwise it is VERIFIED
for `clean` and **WARN** for `flagged`, `unchecked` and `pending`. A WARN does
not make the token invalid. A `v=5` token without `location` reads
NOT-CHECKED. `BrowserReport::location()` returns the position (`None` when absent
or malformed). The position, like the verdict, is octet's statement: the check
proves octet signed it, not that the device was there.

The digests themselves are defined as: `s0 = SHA-256(challenge token)`,
`s1.bundle = SHA-256(signed bundle JSON)`, `s1.sig = SHA-256(raw S1 signature)`,
`env = SHA-256(request body)`, `s2.h = SHA-256(edge signature token)`, and
`rcpt = SHA-256(concatenation of SHA-256(receipt token), sorted bytewise)`.

### 9.3 Root manifest

Every key list above is served by octet's geo server, so on its own it is only as
trustworthy as that server. octet's **offline root** (a P-256 key on a hardware
token, never on a server) signs one **manifest** listing every verdict key and
every challenge key. When a manifest is checked, a key the root didn't list is
refused.

- **Where:** `https://geo.octetproof.com/.well-known/octet-browser-manifest.json.jws`,
  a compact JWS whose payload is the manifest bytes exactly.
- **Roots are pinned, never fetched** from the server being checked: built into
  the binary (`browser::PINNED_ROOTS_JSON`) or passed with `--roots <file>`
  (`{"roots":[...]}`, EC P-256 JWKs, `octet_purpose` `octet-root`). Without a
  pinned root the manifest checks are NOT-CHECKED and nothing is fetched.
- **Built-in roots** (first root ceremony, 2026-10-12), either of which may sign
  a manifest. Each is an ES256 key generated on its own YubiKey (PIV slot 9c,
  PIN and touch policy `always`); the key's Yubico attestation chains to Yubico
  Attestation Root 1 and attests exactly this public key.

  | kid | x | y |
  |---|---|---|
  | `octet-root-a-2026-10` | `-TTm69g0eOIcWb-I9gVwsZCsSNTSPJIjmuJQetUVO7o` | `SfDnpa7Jtnw8FDYvcPnZUJZN8D2wQSztUMlucUHyM6A` |
  | `octet-root-b-2026-10` | `Nl3Zsqh92UZPPCVGqpQYPP-pZoKI7_YNhGG4qaS4qM8` | `6MdPuYVrKIeDV4_gSDfqL5EnABIwXSyjo8-gd3i9TtM` |

**`root-manifest`:**

1. The header is exactly `{"alg":"ES256","typ":"octet-root+jws;v=1","kid"}`;
   any other field is refused. `kid` must name a pinned root. The signature is
   ES256 raw `r‖s` over `b64url(header).b64url(payload)` (not DER).
2. The payload has `typ "octet-browser-manifest"`, `v` 1, a positive integer
   `seq`, integer `iat` / `exp` with `exp − iat` ≤ 400 days, and a non-empty
   `roots` (the roots that may sign the next manifest).
3. **Rollback:** a `seq` lower than the highest already seen FAILS. The
   verifier is stateless, so the caller keeps that number
   (`min_manifest_seq` in, `manifest_seq` out; `--manifest-seq-store <file>` in
   the CLI). The server does not track it.
4. **Expiry:** VERIFIED until `exp` (the detail notes the last 30 days); **WARN**
   after `exp` within a 14-day grace (the window in which octet's server still
   runs); **FAILED** after that. A long-expired manifest is a stale key list, and
   expiry is what bounds a freeze attack (serving an old list after a key is
   revoked).

**`manifest-verdict-key`:** the verdict token's `kid` must be in `verdictKeys`
with the same key material (`kty`, `crv`, `x`, `y`), else FAILED. The entry's
`octet_not_before` / `octet_not_after` / `octet_status` then drive `key-validity`
(§9.2), which therefore runs instead of reading NOT-CHECKED.

**`manifest-challenge-key`:** the same for the challenge's footer `kid` against
`challengeKeys`, once the session link verified.

A manifest that FAILS is not used for the key checks (they read NOT-CHECKED);
one in its WARN grace still is.

### 9.4 Out of scope

- Whether the browser's signals, and so the verdict (`alarm`, `confidence`,
  `country`), are true. The token proves octet said it, not that it is right.
- The `deviceKey`: an opaque, partner-scoped identifier.
- `clientNetMatch` (`v=3`, optional boolean): whether the report came from the
  client network the partner's backend saw. octet makes the comparison; no token
  carries the network, so there is nothing to recompute. It is reported as
  signed, and `false` is a valid result, not a verification failure. Absent when
  the partner sent no client IP.
- `clientNet` (older `v=1` / `v=2` tokens only): an opaque informational claim.
  It is never decoded or printed. A challenge's optional `cn` claim (a keyed
  per-licence tag) is likewise opaque and ignored; `s0` still covers the whole
  challenge token.
- That the `sessionRef` is one the partner issued, and replay of an old token:
  the partner checks both against its own records.

### 9.5 Output and exit codes

`--json` emits `valid` (no check failed), `verdict` (`VERIFIED`, `INCONCLUSIVE`
or `FAILED`), `passes_gate`, `version` (the `typ` suffix), `stage`, `revision`
and `incomplete` (`v=4`, or `v=5` with the early verdict, else `null`),
`location` (`v=5`: `lat`, `lon`, `accuracyM`, `check`, the coordinates `null`
unless `clean`; else `null`), `lid` (when the session
link verified), `manifest_seq` (when the root manifest verified),
`client_net_match` (the signed `clientNetMatch`, or `null`), `claims`
(only when `verdict-jws` VERIFIED) and `checks`
(`name` / `status` / `detail`). Exit codes: `0` no check failed, `1` a check
failed, `2` usage, IO or JWKS error, `3` a valid `v=4` or `v=5` verdict that is not final
(provisional, or final but incomplete), unless `--accept-provisional`.

Golden vectors in `test-vectors/browser-verdict-chain/`: `chain-vector.json`
(deterministic, shared with octet-browser's server and edge), `dev-vector.json`
(a real verdict from octet-browser's dev stack, through S0, S1, S2 and the edge
log; verify it at its `nowForChecks`), `manifest-vector.json` (a root manifest signed by the dev root `root-dev-1`,
which production never trusts, with timestamps for each expiry window), and
`verdict-v4-vectors.json` / `verdict-v3-golden.json` (the `v=4` profile's valid
and invalid tokens, and the `v=3` token a licence not opted in keeps getting,
signed with a test-only key; their chain digests are placeholders).

## 10. Transparency log inclusion (`tlog`, `--features browser`)

octet logs its public objects, the browser product's root manifests and
releases, in a transparency log at `https://log.octetproof.com/browser`: a C2SP
tlog-tiles log with RFC 9162 hashing, whose checkpoints are C2SP signed notes
with Ed25519. `octet-verify tlog` checks, offline, that an entry is in that log.

```
octet-verify tlog <bundle.json|-> [--manifest <url|file> [--roots <file>] | --log-vkey <vkey>...]
    [--witness <vkey>...] [--quorum <n>] [--state <file> [--consistency <file>]]
    [--sha256 <hex> | --artifact <file>] [--name <file name>] [--now <unix-seconds>] [--json]
```

The library entry points are `tlog::verify_bundle`, `tlog::check_consistency`
and `tlog::log_keys_from_manifest`.

### 10.1 The proof bundle

```
{"v": 1, "index": <n>, "size": <n>, "entry": <base64url>, "path": [<base64url>, ...], "checkpoint": <signed note>}
```

`entry` is the entry's bytes, each `path` element a 32-byte hash (both base64url
without padding), and `checkpoint` the signed note as text. Any other field is
refused, including `verdict` (a verdict token's proof into an hour batch, which
this verifier does not check yet). `index` and `size` are at most 2^53 − 1, and
`path` at most 64 hashes.

### 10.2 Checks

1. **Log key.** With `--manifest`, the root manifest is verified with the pinned
   roots (§9.3) and the log keys are its `logKeys`: Ed25519 public JWKs with
   `octet_purpose` `"tlog"`, each signing as its `octet_origin`. A manifest that
   lists no `logKeys` (every one up to `seq 3`; `seq 4`, of 11 Nov 2026, is the
   first to list the log key), or no `--manifest`, falls back to
   the production key built into this binary,
   `log.octetproof.com/browser+7cbbf8dc+AY+W5wQKXobt/BXgqsq9u2NFLZbHdW/BUeS/lqu3DFHm`
   (kid `tlog-7cbbf8dc`); `log-key` is then NOT-CHECKED, as it is for a key given
   with `--log-vkey`. Any of the keys may have signed.
2. **Checkpoint** (c2sp.org/signed-note, c2sp.org/tlog-checkpoint). The note is
   `text ‖ "\n" ‖ signature lines`, each `"— " name " " base64(keyID(4) ‖ sig) "\n"`
   in canonical standard base64, at most 64 of them; a control character other
   than `\n` refuses it. A key's ID is `SHA-256(name ‖ 0x0A ‖ type ‖ public key)[:4]`.
   A signature by an unknown (name, key ID) is skipped; one by a known key must
   verify or the note is refused; the log key (type `0x01`, Ed25519 over the text,
   verified strictly) must have signed. The text is exactly
   `origin "\n" size "\n" base64(root) "\n"`, with no extension lines, a canonical
   decimal size and a 32-byte root, and the origin must be the log key's name.
   Witness keys (`--witness`, type `0x04`) cosign
   `"cosignature/v1\ntime " T "\n" ‖ text`, the signature bytes being
   `u64be(T) ‖ sig`; at least `--quorum` distinct witnesses must have cosigned, and
   a cosignature more than 300 s after the verification time is refused. The log
   requires its witness's cosignature since 10 Nov 2026, and so does this check by
   default: without `--witness` the witness is the one built into this binary,
   `witness.octetproof.com/octet-verify+33161baf+BCnmA+Bq5n8tdIGwP6g+tyvTFPdZNfXBU3mWhV9MYZPK`
   (`tlog::PROD_WITNESS_VKEY`), and the quorum is 1. `--witness` replaces it.
   `--quorum 0` requires no cosignature, for offline or test use, and reports
   `witness` NOT-CHECKED. The log may serve a new checkpoint for a short time
   before the witness has cosigned it; this check refuses it until then. Only the
   checkpoint being verified needs the cosignature: a tree head kept in `--state`
   is trusted as it is (check 6). The library's `CheckpointPolicy` has no default
   witness; a caller passes `PROD_WITNESS_VKEY` and quorum 1 itself.
3. **Inclusion** (RFC 9162 §2.1.3.2). The bundle's `size` must be the
   checkpoint's, and `SHA-256(0x00 ‖ entry)` at `index` must lead through `path`
   to the checkpoint's root, with `node = SHA-256(0x01 ‖ left ‖ right)`.
4. **Entry.** `"octet-tlog/v1\n" ‖ kind ‖ "\n" ‖ body`, where the body is canonical
   JSON (sorted keys, no whitespace, strings, booleans and safe integers only) with
   exactly the kind's fields:

   | Kind | Body |
   |---|---|
   | `manifest` | `seq`, `iat` (positive integers), `kid` (the root that signed it), `sha256` (hex SHA-256 of the manifest's compact JWS, trimmed) |
   | `release` | `tag` (`vX.Y.Z[-pre]`), `commit` (40 hex), `files` (plain file name → hex SHA-256, at least one) |
   | `list` | `list` (`edge-keys` or `revocations`), `env` (non-empty string), `seq` (non-negative integer, the list's own), `sha256` (hex SHA-256 of the licence backend's compact JWS with leading and trailing ASCII whitespace removed) |

   Other kinds (`verdict-hour`) are refused for now. A `list` entry logs only the
   hash: the JWS names partners.
5. **Artifact** (with `--sha256` or `--artifact`). A release entry must list the
   digest, under `--name` when given; a manifest or list entry must record it.
   `--artifact` hashes the file, trimmed when the entry is a manifest's or a
   list's; a list file that is not a compact JWS after trimming FAILs.
6. **Consistency** (with `--state`). The state file holds the tree head kept from
   before, `{origin, size, root}`. The checkpoint must be the same log's; at the
   same size it must have the same root (another root is a fork); at another size
   `--consistency` must give an RFC 9162 §2.1.4.2 proof,
   `{first, second, first_root, second_root, proof}` (roots in standard base64,
   proof hashes in base64url), from the smaller head to the larger. On first use the
   head is kept and the check is NOT-CHECKED; after a verified run with a larger
   checkpoint, the file moves forward to it. Without `--state`, a checkpoint that
   forks from one seen before goes unnoticed.

### 10.3 Output and exit codes

`--json` emits `valid`, `index`, `checkpoint` (`origin`, `size`, `root`,
`log_vkey`, `cosigned`), `entry` (its kind and fields) and `checks`
(`name` / `status` / `detail`). Exit codes: `0` verified, `1` a check failed, `2`
usage or IO error.

Vectors in `test-vectors/tlog-prod/`: the production log at size 7, with one
bundle per entry, consistency proofs from every earlier size, and ten cases that
must be refused. The checkpoint is cosigned by the witness octet-verify's
maintainers run for this log:

    witness.octetproof.com/octet-verify+33161baf+BCnmA+Bq5n8tdIGwP6g+tyvTFPdZNfXBU3mWhV9MYZPK

The CLI requires its cosignature by default (§10.2, check 2).

`test-vectors/tlog-prod/seq4/` takes the log to size 9: root manifest `seq 4`
(leaf 8), the first that lists the log key, and release v1.10.0 (leaf 7), with the
cosigned size-9 checkpoint and consistency proofs from sizes 7 and 8.
