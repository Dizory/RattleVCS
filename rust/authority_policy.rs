// SPDX-License-Identifier: MIT
//! Canonical, operator-configured HTTPS authority. No URL, DNS lookup, or
//! request-derived trust. TLS certificate/name verification belongs to the
//! TLS terminating proxy and its clients, not the private plaintext edge.
pub fn dns_name(h: &str) -> bool {
    // Reject numeric endings (including browser legacy IPv4 forms) rather
    // than accepting a name interpreted as a different host by another URL parser.
    h.len() <= 253 && h.contains('.') &&
        h.rsplit('.').next().is_some_and(|x| x.bytes().any(|b| b.is_ascii_lowercase())) &&
        h.split('.').all(|x| !x.is_empty() && x.len() <= 63 &&
            !x.starts_with('-') && !x.ends_with('-') &&
            x.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
        && !h.rsplit('.').next().is_some_and(|x| x.strip_prefix("0x").is_some_and(
            |v| v.bytes().all(|b| b.is_ascii_hexdigit())))
}
pub fn canonical(s: &str) -> bool {
    let (h,p) = s.split_once(':').map_or((s,None), |(h,p)| (h,Some(p)));
    dns_name(h) && p.is_none_or(|p| !p.starts_with('0') && p != "443" &&
        p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0))
}
pub fn worker(s: &str) -> bool {
    canonical(s) && s.split_once(':').is_some_and(|(h,p)|
        h.ends_with(".invalid") && p.parse::<u16>().is_ok_and(|n| n >= 1024))
}
pub fn for_port(host: &str, port: u16) -> Option<String> {
    if !dns_name(host) || port == 0 { return None; }
    Some(if port == 443 { host.to_owned() } else { format!("{host}:{port}") })
}
pub fn tuple(public: &str, browser: Option<&str>, lfs: Option<(&str,&str)>) -> bool {
    canonical(public) && browser.is_none_or(|b| b == public) &&
        lfs.is_none_or(|(h,p)| !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()) &&
            p.parse::<u16>().ok().and_then(|n| for_port(h,n)).as_deref() == Some(public))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn public_and_internal_are_separate() {
        for h in ["git.example.org","git.example.org:8443","fixture.invalid:8443","xn--80a.example.org"] {
            assert!(canonical(h),"{h}");
        }
        for h in ["https://git.example.org","git.example.org:443","git.example.org:0",
            "git.example.org:+8443","git.example.org:08443","git.example.org:65536",
            "GIT.example.org","git.example.org.","git..example.org","-git.example.org",
            "user@git.example.org","git.example.org/path","git.example.org?x","git.example.org#x",
            "git.example.org%00","git.example.org\\x","127.0.0.1","127.1","0x7f.0x1",
            "[::1]","git.example.org:8443:1234","example.123","localhost","git.example.org\n"] {
            assert!(!canonical(h),"{h}");
        }
        assert!(worker("worker.example.invalid:8443"));
        for h in ["worker.example.org:8443","worker.example.invalid","worker.example.invalid:443",
            "worker.example.invalid:80","worker.example.invalid:+8443","worker.invalid:08443"] {
            assert!(!worker(h),"{h}");
        }
    }
    #[test] fn public_tuple_and_canonical_lfs() {
        assert_eq!(for_port("git.example.org",443).as_deref(),Some("git.example.org"));
        assert_eq!(for_port("fixture.invalid",8443).as_deref(),Some("fixture.invalid:8443"));
        assert!(tuple("git.example.org",Some("git.example.org"),Some(("git.example.org","443"))));
        assert!(tuple("fixture.invalid:8443",Some("fixture.invalid:8443"),Some(("fixture.invalid","8443"))));
        assert!(tuple("git.example.org",None,None));
        for (h,p) in [("bad.example.org","443"),("git.example.org","8443"),("git.example.org","+443"),("git.example.org","0443")] {
            assert!(!tuple("git.example.org",None,Some((h,p))));
        }
        assert!(!tuple("git.example.org",Some("git.example.org:443"),None));
        assert!(!tuple("git.example.org",Some("bad.example.org"),None));
    }
}
