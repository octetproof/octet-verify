//! The plaintext-URL policy shared by every network path: backend fetch
//! ([`crate::backend`]) and the Play Integrity decode call (`integrity`), which
//! send a bearer credential, and [`fetch_text`], which fetches trust material
//! (a JWKS, a signed manifest, a log bundle). One copy, so the paths cannot
//! drift apart again.

use std::io::Read;
use std::time::Duration;

/// Largest document [`fetch_text`] accepts.
const MAX_FETCH_BYTES: u64 = 4 * 1024 * 1024;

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
pub fn check_url_scheme(base: &str, what: &str) -> Result<(), String> {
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

/// GET `url` as text, for trust material such as a JWKS: the URL must pass
/// [`check_url_scheme`], redirects are not followed (a 3xx is an error naming
/// its `Location`), and anything but a 200 is an error. Over plain HTTP, or
/// after an https→http redirect, anyone on the path could swap the keys the
/// caller is about to trust.
pub fn fetch_text(url: &str) -> Result<String, String> {
    check_url_scheme(url, "fetch")?;
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(20)).redirects(0).build();
    let resp = match agent.get(url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(code, r)) if (300..400).contains(&code) => {
            return Err(redirect_error(url, code, r.header("location")));
        }
        Err(e) => return Err(format!("{url}: {e}")),
    };
    match resp.status() {
        200 => {}
        code if (300..400).contains(&code) => return Err(redirect_error(url, code, resp.header("location"))),
        code => return Err(format!("{url}: HTTP {code}")),
    }
    let mut body = String::new();
    resp.into_reader()
        .take(MAX_FETCH_BYTES + 1)
        .read_to_string(&mut body)
        .map_err(|e| format!("{url}: {e}"))?;
    if body.len() as u64 > MAX_FETCH_BYTES {
        return Err(format!("{url}: response exceeds {MAX_FETCH_BYTES} bytes"));
    }
    Ok(body)
}

fn redirect_error(url: &str, code: u16, location: Option<&str>) -> String {
    format!("{url}: HTTP {code} redirect to {:?} not followed; pass the final URL", location.unwrap_or(""))
}

#[cfg(test)]
mod tests {
    use super::check_url_scheme as check;
    use super::fetch_text;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// A local server answering one request with `response`.
    fn serve_once(response: String) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            conn.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match conn.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            conn.write_all(response.as_bytes()).unwrap();
        });
        (base, handle)
    }

    #[test]
    fn fetch_refuses_plain_http_to_a_public_host() {
        let e = fetch_text("http://example.com/jwks.json").unwrap_err();
        assert!(e.contains("refusing plaintext"), "{e}");
        assert!(fetch_text("http://10.evil.com/jwks.json").is_err());
    }

    #[test]
    fn fetch_reads_a_200_from_a_lan_host() {
        let (base, server) = serve_once(
            "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"keys\":[]}".into(),
        );
        assert_eq!(fetch_text(&format!("{base}/jwks.json")).unwrap(), "{\"keys\":[]}");
        server.join().unwrap();
    }

    /// SECURITY regression: a redirect is not followed, so a swapped JWKS at the
    /// target is never read.
    #[test]
    fn fetch_does_not_follow_redirects() {
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        target.set_nonblocking(true).unwrap();
        let (base, server) = serve_once(format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{}/evil.json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            target.local_addr().unwrap()
        ));
        let e = fetch_text(&format!("{base}/jwks.json")).unwrap_err();
        server.join().unwrap();
        assert!(e.contains("302 redirect") && e.contains("evil.json"), "{e}");
        assert!(target.accept().is_err(), "the redirect target must not be contacted");
    }

    #[test]
    fn fetch_refuses_a_non_200() {
        let (base, server) = serve_once(
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
        );
        let e = fetch_text(&base).unwrap_err();
        server.join().unwrap();
        assert!(e.contains("404"), "{e}");
    }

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
