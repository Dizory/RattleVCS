// SPDX-License-Identifier: MIT
//! Event subscriptions are explicit. Never deliver file contents, issue
//! bodies, credentials, or raw user-provided headers.
pub const EVENTS: &[(&str, &str, &str)] = &[
    ("git", "Изменения веток", "Push"),
    ("issue", "Задачи", "Issues"),
    ("pr", "Запросы на слияние", "Pull requests"),
    ("discussion", "Обсуждения", "Discussions"),
    ("release", "Релизы", "Releases"),
    ("package", "Пакеты", "Packages"),
    ("actions", "Проверки", "Actions"),
    ("pages", "Сайт", "Pages"),
];
pub fn accepts(mask: i64, kind: &str) -> bool {
    let Some((group, _)) = kind.split_once('.') else {
        return false;
    };
    EVENTS
        .iter()
        .position(|v| v.0 == group)
        .is_some_and(|i| mask & (1 << i) != 0)
}
pub fn target(url: &str) -> Option<(&str, &str)> {
    let input = url.strip_prefix("https://")?;
    let i = input.find('/')?;
    let (host, path) = input.split_at(i);
    if host.len() > 253
        || !host.contains('.')
        || !host
            .rsplit('.')
            .next()?
            .bytes()
            .all(|b| b.is_ascii_lowercase())
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        || [
            "localhost",
            "local",
            "internal",
            "localdomain",
            "home",
            "lan",
            "onion",
        ]
        .contains(&host.rsplit('.').next()?)
        || path.len() > 512
        || path.split('/').any(|s| matches!(s, "." | ".."))
        || path.contains("//")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.~".contains(&b))
    {
        return None;
    }
    Some((host, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_https_endpoint_and_topics() {
        for url in [
            "http://hooks.example/",
            "https://127.0.0.1/post",
            "https://[::1]/",
            "https://user@hooks.example/post",
            "https://hooks.example:443/a",
            "https://foo.local/a",
            "https://hooks.example/x?secret=1",
            "https://hooks.example/a\r\nX: v",
            "https://hooks.example/../x",
            "https://hooks.example//evil.org",
        ] {
            assert!(target(url).is_none(), "{url:?}")
        }
        assert_eq!(
            target("https://hooks.example/rattle-v1/push"),
            Some(("hooks.example", "/rattle-v1/push"))
        );
        assert!(accepts(5, "git.push") && accepts(5, "pr.opened") && !accepts(5, "issue.opened"));
    }
}
