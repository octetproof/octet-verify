//! The plaintext-URL policy shared by every endpoint that receives a bearer
//! credential: backend fetch ([`crate::backend`]) and the Play Integrity decode
//! call (`integrity`). One copy, so the two paths cannot drift apart again.

/// HTTPS is always allowed; plain HTTP only for a LAN-dev host: `localhost`, or
/// a literal IPv4 address in 127.0.0.0/8, 10.0.0.0/8 or 192.168.0.0/16.
/// Everything else is refused, so a typo'd or downgraded URL fails loud rather
/// than sending the credential in the clear. `what` names the URL in errors.
///
/// The host is matched as a *parsed* IPv4 address, never a string prefix: a
/// prefix match (`starts_with("10.")`) would let a DNS name such as
/// `10.evil.com` through. An authority with userinfo (`@`) is refused, so
/// `http://10.0.0.5:80@evil.com` cannot pass as `10.0.0.5`. IPv6 literals are
/// not parsed, so `http://[..]` is refused too (fail closed).
///
/// This checks the first request only. Callers must also turn off redirect
/// following (`redirects(0)`), or a 3xx could move the credential to a host
/// this check never saw.
pub(crate) fn check_url_scheme(base: &str, what: &str) -> Result<(), String> {
    if base.strip_prefix("https://").is_some() {
        return Ok(());
    }
    let Some(rest) = base.strip_prefix("http://") else {
        return Err(format!("{what} url must start with https:// (or http:// for LAN dev): {base:?}"));
    };

    // The authority runs to the first '/'; strip an optional all-digit ":port".
    let authority = rest.split('/').next().unwrap_or("");
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => "",
        None => authority,
    };
    let lan = !authority.contains('@')
        && (host == "localhost"
            || host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| {
                let o = ip.octets();
                ip.is_loopback()                       // 127.0.0.0/8
                    || o[0] == 10                      // 10.0.0.0/8
                    || (o[0] == 192 && o[1] == 168)    // 192.168.0.0/16
            }));
    if lan {
        return Ok(());
    }
    Err(format!(
        "refusing plaintext http:// to non-LAN host {host:?} for the {what} url: use https://. Plain \
         http is allowed only for LAN dev — localhost, or a literal IP in \
         127.0.0.0/8, 10.0.0.0/8, or 192.168.0.0/16."
    ))
}

#[cfg(test)]
mod tests {
    use super::check_url_scheme as check;

    fn ok(u: &str) -> bool {
        check(u, "test").is_ok()
    }

    #[test]
    fn https_and_lan_http_only() {
        assert!(ok("https://api.octetproof.com"));
        assert!(ok("http://localhost:8000"));
        assert!(ok("http://127.0.0.1:8000"));
        assert!(ok("http://10.0.0.5"));
        assert!(ok("http://10.0.0.5:8000"));
        assert!(ok("http://192.168.1.20:8000/"));
        // Plaintext to a public host is refused: credentials ride here.
        assert!(!ok("http://api.octetproof.com"));
        assert!(!ok("http://8.8.8.8"));
        assert!(!ok("ftp://nope"));
        // 172.16/12 is RFC1918 but outside the documented allowlist; so is
        // link-local 169.254/16.
        assert!(!ok("http://172.16.0.1"));
        assert!(!ok("http://169.254.169.254"));
    }

    /// SECURITY regression: a host that only *starts with* an allowed prefix is
    /// a DNS name, not a LAN IP.
    #[test]
    fn prefix_lookalikes_are_refused() {
        for u in [
            "http://10.evil.com",
            "http://127.attacker.com",
            "http://192.168.evil.com",
            "http://169.254.evil.com",
            "http://10.0.0.5.attacker.com",
            "http://localhost.attacker.com",
            "http://10.evil.com:8000/v1/proofs/auth",
        ] {
            assert!(!ok(u), "{u}");
        }
    }

    /// SECURITY regression: userinfo and odd ports cannot dress a public host up
    /// as a LAN one.
    #[test]
    fn userinfo_and_bad_ports_are_refused() {
        for u in [
            "http://10.0.0.5:80@evil.com",
            "http://10.0.0.5@evil.com",
            "http://evil.com@10.0.0.5",
            "http://user:pw@10.0.0.5",
            "http://10.0.0.5:80x",
            "http://167772165", // 10.0.0.5 as a decimal integer
            "http://[::1]:8000",
        ] {
            assert!(!ok(u), "{u}");
        }
    }
}
