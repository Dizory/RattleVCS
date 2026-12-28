// SPDX-License-Identifier: MIT
use super::{browser_issue, repo_pages, send, Delivery};
use std::{
    io::Read,
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};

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
