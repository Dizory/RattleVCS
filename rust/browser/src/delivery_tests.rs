// SPDX-License-Identifier: MIT
use super::{
    browser_issue, owned_fd, repo_pages, repo_pull_review, send, serve_owned_requests, Delivery,
    OWNED_FD_REQUEST_LIMIT, OWNED_FD_WATCHDOG,
};
use std::{
    io::Read,
    net::{TcpListener, TcpStream},
    os::unix::net::{UnixDatagram, UnixStream},
    thread,
    time::{Duration, Instant},
};

#[test]
fn owned_browser_survives_the_old_deadline_and_acknowledges_its_last_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (stream, _) = listener.accept().unwrap();
    let (owner, child) = UnixDatagram::pair().unwrap();
    owner.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let started = Instant::now() - Duration::from_secs(241);
    let worker = thread::spawn(move || {
        let mut dispatched = 0;
        let clean = serve_owned_requests(&child, started, || true, |_| {
            dispatched += 1;
            None
        });
        (clean, dispatched)
    });

    let mut ack = [0; 2];
    for _ in 0..OWNED_FD_REQUEST_LIMIT {
        owned_fd::send_stream(&owner, &stream).unwrap();
        assert_eq!(owner.recv(&mut ack).unwrap(), 1);
        assert_eq!(ack[0], b'D');
    }
    owned_fd::send_stream(&owner, &stream).unwrap();
    assert_eq!(worker.join().unwrap(), (false, OWNED_FD_REQUEST_LIMIT));
}

#[test]
fn owned_browser_stops_at_lifetime_eof_or_the_watchdog() {
    let (owner, child) = UnixDatagram::pair().unwrap();
    owner.send(b"unexpected datagram").unwrap();
    let (owner_life, mut life) = UnixStream::pair().unwrap();
    drop(owner_life);
    assert!(serve_owned_requests(
        &child,
        Instant::now() - Duration::from_secs(241),
        || {
            let mut byte = [0];
            assert_eq!(life.read(&mut byte).unwrap(), 0);
            false
        },
        |_| panic!("dispatched after lifetime EOF"),
    ));
    assert!(serve_owned_requests(
        &child,
        Instant::now() - OWNED_FD_WATCHDOG,
        || panic!("checked owner liveness after the watchdog"),
        |_| panic!("dispatched after the watchdog"),
    ));
}

fn response(delivery: Delivery, code: u16, body: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    let reader = thread::spawn(move || {
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut bytes = String::new();
        client
            .take((repo_pages::MAX_CODE_PAGE + 4096) as u64)
            .read_to_string(&mut bytes)
            .unwrap();
        bytes
    });
    send(&mut stream, code, body, None, None, delivery);
    drop(stream);
    reader.join().unwrap()
}

#[test]
fn login_and_repository_pages_send_the_renderers_local_image_policy() {
    let login = rv_ui::login(rv_ui::Locale::Ru, None);
    assert!(login.contains(rv_ui::FAVICON_PATH));
    for delivery in [Delivery::Standard, Delivery::Code] {
        let wire = response(delivery, 200, &login);
        let (headers, body) = wire.split_once("\r\n\r\n").unwrap();
        assert_eq!(body, login);
        for &(name, value) in rv_ui::HTML_HEADERS {
            let prefix = format!("{name}: ");
            let values: Vec<_> = headers
                .lines()
                .filter_map(|line| line.strip_prefix(&prefix))
                .collect();
            assert_eq!(values, [value], "{name}");
        }
        let policy = headers
            .lines()
            .find_map(|line| line.strip_prefix("Content-Security-Policy: "))
            .unwrap();
        for rule in [
            "default-src 'none'",
            "img-src 'self'",
            "frame-ancestors 'none'",
        ] {
            assert!(
                policy.split(';').map(str::trim).any(|s| s == rule),
                "{rule}"
            );
        }
    }
}

#[test]
fn only_public_form_navigation_may_arrive_from_other_sites() {
    use super::human_auth::public_entry;
    let mode = Some("navigate");
    let dest = Some("document");
    for path in ["/", "/login"] {
        assert!(public_entry("GET", path, None, None, None));
        for site in [Some("same-site"), Some("cross-site")] {
            assert!(public_entry("GET", path, site, mode, dest));
            for method in ["POST", "HEAD", "OPTIONS"] {
                assert!(!public_entry(method, path, site, mode, dest));
            }
            assert!(!public_entry("GET", path, site, Some("cors"), dest));
            assert!(!public_entry("GET", path, site, mode, Some("iframe")));
            assert!(!public_entry("GET", path, site, None, None));
        }
        // Direct visits and local links retain the normal session-aware path.
        for site in [Some("none"), Some("same-origin"), Some("other"), None] {
            assert!(!public_entry("GET", path, site, mode, dest));
        }
    }
    for path in ["/?q=test", "/login?next=/", "/logout", "/settings", "/r/private"] {
        assert!(!public_entry("GET", path, Some("cross-site"), mode, dest));
        assert!(!public_entry("GET", path, None, None, None));
    }
}

#[test]
fn only_sign_in_html_enables_the_pinned_reveal_script() {
    let form = rv_ui::login(rv_ui::Locale::En, None);
    let policy = rv_ui::SIGNIN_SCRIPT_POLICY;
    assert!(policy.starts_with("script-src 'sha256-"));
    for status in [200, 401] {
        let wire = response(Delivery::SignIn, status, &form);
        let (headers, page) = wire.split_once("\r\n\r\n").unwrap();
        assert_eq!(page, form);
        assert!(headers.starts_with(&format!("HTTP/1.1 {status} ")));
        assert_eq!(headers.matches("Content-Security-Policy: ").count(), 1);
        assert!(headers.contains(&format!("base-uri 'none'; {policy}\r\n")));
        assert!(headers.contains("form-action 'self'"));
        assert!(!headers.contains("unsafe-inline"));
        assert!(!headers.contains("Set-Cookie:"));
    }
    for (delivery, code, body) in [
        (Delivery::SignIn, 200, "ok"),
        (Delivery::SignIn, 401, "unauthorized"),
        (Delivery::SignIn, 403, form.as_str()),
        (Delivery::SignIn, 303, "/"),
        (Delivery::Standard, 200, form.as_str()),
        (Delivery::Code, 200, form.as_str()),
    ] {
        let wire = response(delivery, code, body);
        let (headers, _) = wire.split_once("\r\n\r\n").unwrap();
        assert!(!headers.contains("script-src"));
        assert!(headers.contains("default-src 'none'"));
    }
}

#[test]
fn large_code_html_uses_its_own_budget_on_the_wire() {
    for len in [browser_issue::MAX_PAGE + 1, repo_pages::MAX_CODE_PAGE] {
        let body = format!("<!doctype html>{}", "a".repeat(len - 15));
        let wire = response(Delivery::Code, 200, &body);
        let (headers, page) = wire.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(headers.contains(&format!("Content-Length: {len}\r\n")));
        assert!(headers.contains("Cache-Control: no-store"));
        assert!(!headers.contains("Set-Cookie:"));
        assert_eq!(page, body);
    }
}

#[test]
fn pull_conversation_budget_covers_only_html_and_stale_confirmations() {
    let limit = repo_pull_review::MAX_PAGE;
    let html = format!("<!doctype html>{}", "a".repeat(limit - 15));
    for code in [200, 409] {
        let wire = response(Delivery::PullReview, code, &html);
        let (headers, page) = wire.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with(&format!("HTTP/1.1 {code} ")));
        assert!(headers.contains(&format!("Content-Length: {limit}\r\n")));
        assert!(headers.contains("Cache-Control: no-store"));
        assert!(!headers.contains("Set-Cookie:"));
        assert_eq!(page, html);
    }

    let over = format!("{html}x");
    for (delivery, code, body) in [
        (Delivery::PullReview, 200, &over[..]),
        (Delivery::PullReview, 409, &over),
        (Delivery::PullReview, 200, &html[15..]),
        (Delivery::PullReview, 400, &html),
        (Delivery::PullReview, 403, &html),
        (Delivery::Standard, 200, &html),
        (Delivery::Standard, 409, &html),
        (Delivery::Code, 409, &html),
    ] {
        let wire = response(delivery, code, body);
        assert!(wire.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(!wire.contains("aaaaaaaaaa"));
    }
}

#[test]
fn default_budget_still_applies_to_non_code_and_failures() {
    let payload = "private".repeat(browser_issue::MAX_PAGE / 7 + 1);
    let html = format!("<!doctype html>{payload}");
    let over = format!(
        "<!doctype html>private{}",
        "a".repeat(repo_pages::MAX_CODE_PAGE)
    );
    for (delivery, code, body) in [
        (Delivery::Standard, 200, &html),
        (Delivery::Code, 200, &payload),
        (Delivery::Code, 404, &html),
        (Delivery::Code, 200, &over),
    ] {
        let wire = response(delivery, code, body);
        assert!(wire.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(!wire.contains("private"));
    }
}

#[test]
fn search_obeys_code_budget_and_its_own_cooldown() {
    let html = format!("<!doctype html>{}", "a".repeat(browser_issue::MAX_PAGE));
    let wire = response(Delivery::Search, 200, &html);
    assert!(wire.ends_with(&html));
    let rate = response(Delivery::Search, 429, "busy");
    assert!(rate.contains("Retry-After: 1\r\n"));
    let regular = response(Delivery::Standard, 429, "busy");
    assert!(regular.contains("Retry-After: 30\r\n"));
}
