// SPDX-License-Identifier: MIT
//! Exact public route shared by the edge and the borrowed browser.

pub fn request(path: &str) -> Option<(&str, i64)> {
    let tail = path.strip_prefix("/repos/")?;
    let (slug, endpoint) = tail.split_once('/')?;
    if slug.is_empty() || slug.len() > 63 || slug.starts_with('-') || slug.ends_with('-')
        || !slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    let after = if endpoint == "api/v1/events" {
        0
    } else {
        let value = endpoint.strip_prefix("api/v1/events?after=")?;
        let n = value.parse::<i64>().ok()?;
        if !(0..=32768).contains(&n) || n.to_string() != value {
            return None;
        }
        n
    };
    Some((slug, after))
}

#[cfg(test)]
mod tests {
    #[test]
    fn event_routes_have_one_repo_and_cursor() {
        assert_eq!(super::request("/repos/shop/api/v1/events"), Some(("shop", 0)));
        assert_eq!(super::request("/repos/shop/api/v1/events?after=13"), Some(("shop", 13)));
        for path in [
            "/repos/shop/api/v1/events?after=0&after=1", "/repos/shop/api/v1/events?after=01",
            "/repos/SHOP/api/v1/events", "/repos/shop/api/v1/events?after=32769",
            "/repos/shop/api/v1/events?after=%31", "/repos/shop/api/v1/events/",
        ] {
            assert!(super::request(path).is_none());
        }
    }
}
