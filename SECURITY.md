# Security model and reporting

## What a passing verification means

`octet-verify` confirms that a `LocationProof`:

- is internally consistent — its stage attestation chain links correctly and
  the final stage binds every prior signature;
- is signed throughout by **one** P-256 key — the one the proof carries;
- has its `commitment`, `nullifier`, and ZK bytes bound to that signed chain;
- is fresh (within the configured window) and, optionally, not a replay;
- and — only when an envelope and the enrolled Ed25519 key are supplied — is
  bound in its entirety to that device identity by the transport signature.

## What it does NOT establish on a default build

- **That the signing key is genuine device hardware.** A default build does not
  validate the Android certificate chain to Google's hardware-attestation root
  or verify iOS App Attest. Without that, the stage signatures prove the proof is
  self-consistent and self-signed: an attacker who fabricates a proof can sign
  it with their own key and embed that key. The Ed25519 transport signature
  against a key you enrolled out of band resists this; so does a build with
  `--features appattest`, which validates both platforms' attestation to the
  vendor roots (`attestation-root`, `app-attest`). Treat a proof verified with
  neither as integrity-checked, not authenticated.
- The ZK proof, and anything a build or the proof doesn't carry, is reported as
  NOT-CHECKED.

These limits are printed on every run and detailed in `VERIFICATION-SPEC.md` §5.
They are documented gaps, not hidden ones.

## Supported versions

- **The latest release is supported.** Fixes ship in a new release (a patch or
  a minor); older releases are not patched. Releases are announced on GitHub
  and published to crates.io, and each one's `CHANGELOG.md` entry says what
  changed, with a **Security** section when it fixes a verification weakness.
- **The minimum version** is the oldest release that verifies current SDK
  proofs correctly. The SDK documentation names it, and a release that raises
  it says so in its notes. A release below the minimum can fail proofs it should
  pass, or, after a verification weakness is fixed, pass proofs it should fail.
- **The hosted web verifier** always runs the latest release.
- **If a signature algorithm or a pinned root breaks**, you can refuse it
  without upgrading (`--deny-alg`, VERIFICATION-SPEC §4.2). We then publish a
  release that refuses it by default, raise the minimum version, and say in the
  release notes which proofs and devices are affected. Until you upgrade, an
  installed `octet-verify` keeps accepting what it accepted when it was built:
  upgrade promptly when a release has a **Security** section.

## Non-leakage

This crate intentionally excludes all proof-creation logic — no spoof-detection
identifiers, no detection heuristics, none of the SDK's internal wire types. It
depends only on the public, vendored proof schema under `proto/` and the
published verification contract; nothing here can reconstruct how a proof is
produced.

## Reporting a vulnerability

Report suspected verification weaknesses — a forged proof that passes, a valid
proof that fails, or any signature-handling flaw — privately to
**security@octetproof.com**. Please include a minimal proof artifact and the
exact `octet-verify` invocation. Do not open a public issue for a verification
bypass until it has been triaged.
