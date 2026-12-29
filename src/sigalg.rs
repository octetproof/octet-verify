//! Signature algorithms: the names, an accept/deny policy over them, and the
//! [`CryptoPolicy`] a verifier applies to a finished [`Report`](crate::verify::Report).
//!
//! The names are those of `octet-attest-verify`'s `sigalg` module, so a policy
//! written once (`--deny-alg rsa-pkcs1v15-sha256`, or `[algorithms]` in an
//! attestation config) means the same thing in octet-verify, the attestation
//! crate and the bindings. They are kept here, not re-exported, so the default
//! build carries no X.509 code; a test under `--features appattest` fails if
//! the two lists ever differ.
//!
//! The default policy accepts every algorithm verifiers check today, so it
//! changes nothing. A policy is for the day an algorithm must be retired: an
//! operator refuses it in configuration, without waiting for a release.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

/// A signature algorithm an Octet verifier checks. The name ([`SigAlg::name`])
/// is stable and is what configuration files use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum SigAlg {
    /// ECDSA over P-256 with SHA-256: device stage signatures, App Attest
    /// assertions, ES256 JWS, and P-256 certificate links.
    EcdsaP256Sha256,
    /// ECDSA over P-256 with SHA-384 (a certificate link).
    EcdsaP256Sha384,
    /// ECDSA over P-384 with SHA-256 (a certificate link; Apple's App Attest
    /// credential certificate).
    EcdsaP384Sha256,
    /// ECDSA over P-384 with SHA-384 (a certificate link; Apple's App Attest
    /// intermediate, Google's EC attestation root).
    EcdsaP384Sha384,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (a certificate link; Google's RSA
    /// attestation root and many factory keyboxes).
    RsaPkcs1v15Sha256,
    /// RSASSA-PKCS1-v1_5 with SHA-384 (a certificate link).
    RsaPkcs1v15Sha384,
    /// Ed25519: transport envelopes, EdDSA JWS, transparency-log notes.
    /// Verified by `octet-verify`, not by this crate.
    Ed25519,
}

impl SigAlg {
    /// Every algorithm, in a fixed order.
    pub const ALL: &'static [SigAlg] = &[
        SigAlg::EcdsaP256Sha256,
        SigAlg::EcdsaP256Sha384,
        SigAlg::EcdsaP384Sha256,
        SigAlg::EcdsaP384Sha384,
        SigAlg::RsaPkcs1v15Sha256,
        SigAlg::RsaPkcs1v15Sha384,
        SigAlg::Ed25519,
    ];

    /// The stable name, e.g. `"ecdsa-p256-sha256"`.
    pub fn name(self) -> &'static str {
        match self {
            SigAlg::EcdsaP256Sha256 => "ecdsa-p256-sha256",
            SigAlg::EcdsaP256Sha384 => "ecdsa-p256-sha384",
            SigAlg::EcdsaP384Sha256 => "ecdsa-p384-sha256",
            SigAlg::EcdsaP384Sha384 => "ecdsa-p384-sha384",
            SigAlg::RsaPkcs1v15Sha256 => "rsa-pkcs1v15-sha256",
            SigAlg::RsaPkcs1v15Sha384 => "rsa-pkcs1v15-sha384",
            SigAlg::Ed25519 => "ed25519",
        }
    }
}

impl fmt::Display for SigAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for SigAlg {
    type Err = String;
    /// Parse a stable name. An unknown name is an error, never ignored.
    fn from_str(s: &str) -> Result<Self, String> {
        SigAlg::ALL
            .iter()
            .copied()
            .find(|a| a.name() == s)
            .ok_or_else(|| {
                let known: Vec<&str> = SigAlg::ALL.iter().map(|a| a.name()).collect();
                format!(
                    "unknown signature algorithm {s:?} (known: {})",
                    known.join(", ")
                )
            })
    }
}

/// Algorithms every [`AlgPolicy`] refuses, whatever an operator sets. Empty
/// today. When an algorithm breaks, a release adds it here (in this crate and
/// in `octet-verify`'s copy of this module, which a test keeps equal), so the
/// release changes one line. Operator settings add to it; they cannot lift it.
pub const BUILTIN_DENY: &[SigAlg] = &[];

/// Which signature algorithms a verifier accepts.
///
/// An algorithm is allowed when it is in `accept` (or `accept` is unset) and
/// not in `deny`. Every policy denies [`BUILTIN_DENY`], so
/// [`AlgPolicy::default`] accepts everything else (today, everything).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgPolicy {
    accept: Option<BTreeSet<SigAlg>>,
    deny: BTreeSet<SigAlg>,
}

impl Default for AlgPolicy {
    fn default() -> Self {
        AlgPolicy::with_builtin_deny(BUILTIN_DENY)
    }
}

impl AlgPolicy {
    /// A policy from algorithm names. `accept: None` accepts every algorithm
    /// not denied. An unknown name, or an `accept` list that is empty, is an
    /// error: a policy that refuses everything is almost certainly a mistake.
    /// [`BUILTIN_DENY`] is denied as well.
    pub fn from_names<A: AsRef<str>, D: AsRef<str>>(
        accept: Option<&[A]>,
        deny: &[D],
    ) -> Result<Self, String> {
        AlgPolicy::from_names_with(BUILTIN_DENY, accept, deny)
    }

    /// The policy that denies only `builtin`.
    fn with_builtin_deny(builtin: &[SigAlg]) -> Self {
        AlgPolicy {
            accept: None,
            deny: builtin.iter().copied().collect(),
        }
    }

    /// [`AlgPolicy::from_names`] over a given built-in deny list.
    fn from_names_with<A: AsRef<str>, D: AsRef<str>>(
        builtin: &[SigAlg],
        accept: Option<&[A]>,
        deny: &[D],
    ) -> Result<Self, String> {
        let accept = match accept {
            None => None,
            Some([]) => return Err("an empty accept list would refuse every algorithm".into()),
            Some(names) => Some(
                names
                    .iter()
                    .map(|n| n.as_ref().parse())
                    .collect::<Result<BTreeSet<_>, _>>()?,
            ),
        };
        let deny = deny
            .iter()
            .map(|n| n.as_ref().parse())
            .collect::<Result<BTreeSet<SigAlg>, _>>()?;
        let mut policy = AlgPolicy::with_builtin_deny(builtin);
        policy.accept = accept;
        policy.deny.extend(deny);
        Ok(policy)
    }

    /// Add `alg` to the denied set.
    pub fn deny(&mut self, alg: SigAlg) {
        self.deny.insert(alg);
    }

    /// Add `alg` to the accepted set. The first call turns an accept-everything
    /// policy into one that accepts only what is added.
    pub fn accept(&mut self, alg: SigAlg) {
        self.accept.get_or_insert_with(BTreeSet::new).insert(alg);
    }

    /// Whether this policy refuses nothing: no accept list, and nothing denied,
    /// built in or set. A non-empty [`BUILTIN_DENY`] makes this false.
    pub fn is_default(&self) -> bool {
        self.accept.is_none() && self.deny.is_empty()
    }

    /// Whether `alg` is allowed.
    pub fn allows(&self, alg: SigAlg) -> bool {
        !self.deny.contains(&alg) && self.accept.as_ref().is_none_or(|a| a.contains(&alg))
    }

    /// The first algorithm in `used` this policy refuses, if any.
    pub fn first_refused(&self, used: &[SigAlg]) -> Option<SigAlg> {
        used.iter().copied().find(|a| !self.allows(*a))
    }
}

/// What a verifier refuses on top of the default checks: signature algorithms
/// ([`AlgPolicy`]) and a minimum semantic-binding version. Apply it to a
/// finished report with [`crypto_policy_checks`](crate::verify::crypto_policy_checks).
/// The default refuses nothing and adds no lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CryptoPolicy {
    /// Which signature algorithms are accepted.
    pub algorithms: AlgPolicy,
    /// The oldest `octet-semantic-binding` version accepted (1-4). `None`
    /// accepts any, including a proof with no semantic binding.
    pub min_binding_version: Option<u8>,
}

impl CryptoPolicy {
    /// Whether this policy refuses nothing.
    pub fn is_default(&self) -> bool {
        self.algorithms.is_default() && self.min_binding_version.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_are_unique() {
        let mut seen = BTreeSet::new();
        for a in SigAlg::ALL {
            assert_eq!(a.name().parse::<SigAlg>().unwrap(), *a);
            assert!(seen.insert(a.name()), "duplicate name {}", a.name());
        }
    }

    #[test]
    fn unknown_names_are_errors() {
        assert!("ecdsa-p256".parse::<SigAlg>().is_err());
        assert!("ED25519".parse::<SigAlg>().is_err());
        assert!(AlgPolicy::from_names(None::<&[&str]>, &["ml-dsa-44"]).is_err());
        assert!(AlgPolicy::from_names(Some(&["ed25519", "nope"]), &[] as &[&str]).is_err());
    }

    #[test]
    fn default_allows_everything() {
        let p = AlgPolicy::default();
        assert!(p.is_default());
        assert!(SigAlg::ALL.iter().all(|a| p.allows(*a)));
        assert_eq!(p.first_refused(SigAlg::ALL), None);
    }

    #[test]
    fn deny_and_accept_combine() {
        let p = AlgPolicy::from_names(None::<&[&str]>, &["rsa-pkcs1v15-sha256"]).unwrap();
        assert!(!p.allows(SigAlg::RsaPkcs1v15Sha256));
        assert!(p.allows(SigAlg::RsaPkcs1v15Sha384));
        assert_eq!(
            p.first_refused(&[SigAlg::EcdsaP256Sha256, SigAlg::RsaPkcs1v15Sha256]),
            Some(SigAlg::RsaPkcs1v15Sha256)
        );

        let p =
            AlgPolicy::from_names(Some(&["ecdsa-p256-sha256", "ed25519"]), &["ed25519"]).unwrap();
        assert!(p.allows(SigAlg::EcdsaP256Sha256));
        assert!(!p.allows(SigAlg::Ed25519), "deny wins over accept");
        assert!(!p.allows(SigAlg::EcdsaP384Sha384), "not in accept");
        assert!(!p.is_default());
    }

    /// The names must match `octet-attest-verify`'s exactly, so a policy means
    /// the same in both crates and the attestation layer drops no algorithm.
    #[cfg(feature = "appattest")]
    #[test]
    fn names_match_the_attestation_crate() {
        use octet_attest_verify::sigalg::SigAlg as Attest;
        let ours: Vec<&str> = SigAlg::ALL.iter().map(|a| a.name()).collect();
        let theirs: Vec<&str> = Attest::ALL.iter().map(|a| a.name()).collect();
        assert_eq!(ours, theirs);
    }

    /// Both crates refuse the same algorithms by default.
    #[cfg(feature = "appattest")]
    #[test]
    fn builtin_deny_matches_the_attestation_crate() {
        let ours: Vec<&str> = BUILTIN_DENY.iter().map(|a| a.name()).collect();
        let theirs: Vec<&str> = octet_attest_verify::sigalg::BUILTIN_DENY
            .iter()
            .map(|a| a.name())
            .collect();
        assert_eq!(ours, theirs);
    }

    #[test]
    fn the_builtin_deny_list_cannot_be_lifted() {
        assert_eq!(
            AlgPolicy::default(),
            AlgPolicy::with_builtin_deny(BUILTIN_DENY)
        );
        let rsa = [SigAlg::RsaPkcs1v15Sha256];
        let p = AlgPolicy::with_builtin_deny(&rsa);
        assert!(!p.allows(SigAlg::RsaPkcs1v15Sha256));
        assert!(p.allows(SigAlg::RsaPkcs1v15Sha384));
        assert!(
            !p.is_default(),
            "a built-in deny is reported like any other"
        );
        // An operator's accept list that names it does not bring it back.
        let accept = ["rsa-pkcs1v15-sha256", "ed25519"];
        let p = AlgPolicy::from_names_with(&rsa, Some(&accept), &[] as &[&str]).unwrap();
        assert!(!p.allows(SigAlg::RsaPkcs1v15Sha256));
        assert!(p.allows(SigAlg::Ed25519));
        // An operator's deny list adds to it.
        let p = AlgPolicy::from_names_with(&rsa, None::<&[&str]>, &["ed25519"]).unwrap();
        assert!(!p.allows(SigAlg::RsaPkcs1v15Sha256));
        assert!(!p.allows(SigAlg::Ed25519));
    }

    #[test]
    fn an_empty_accept_list_is_refused() {
        assert!(AlgPolicy::from_names(Some(&[] as &[&str]), &[] as &[&str]).is_err());
    }
}
