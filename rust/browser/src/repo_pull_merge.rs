// SPDX-License-Identifier: MIT
//! A scoped confirmation names a PR and its exact reviewed tips. Only the
//! owner resolves branches, checks ancestry and publishes the update.
use super::*;
use browser_pr::{Merge, Outcome, Session};
use rv_git::ReadError;
use std::os::unix::net::UnixDatagram;

struct Form {
    number: u32,
    csrf: String,
    source: String,
    target: String,
}

fn form(slug: &str, raw: &[u8]) -> Option<Form> {
    let mut fields = [const { None }; 5];
    for pair in raw.split(|&b| b == b'&') {
        let i = pair.iter().position(|&b| b == b'=')?;
        let (index, max) = match &pair[..i] {
            b"csrf" => (0, 43),
            b"slug" => (1, 63),
            b"id" => (2, 10),
            b"expected_source" => (3, 40),
            b"expected_target" => (4, 40),
            _ => return None,
        };
        let value = browser_issue::unquote(&pair[i + 1..], max)?;
        if fields[index].replace(value).is_some() {
            return None;
        }
    }
    let [csrf, repo, id, source, target] = fields;
    let (csrf, source, target) = (csrf?, source?, target?);
    let number = u32::try_from(copy_lease::decimal(&id?)?).ok()?;
    if repo? != slug
        || !(1..=i32::MAX as u32).contains(&number)
        || csrf.len() != 43
        || !csrf.bytes().all(alnum)
        || source == target
        || !rv_git::hex_id(source.as_bytes())
        || !rv_git::hex_id(target.as_bytes())
    {
        return None;
    }
    Some(Form {
        number,
        csrf,
        source,
        target,
    })
}

fn prepare(
    f: &volume::Fence,
    slug: &str,
    digest: &[u8; 32],
    v: &Form,
) -> Result<Vec<u8>, ReadError> {
    let repo = repo_pull_open::writer(f, slug, digest, &v.csrf)?;
    Merge {
        session: Session {
            digest,
            username: &repo.actor.name,
            csrf: &v.csrf,
        },
        number: v.number,
        expected_source: &v.source,
        expected_target: &v.target,
    }
    .encode()
    .ok_or(ReadError::Invalid)
}

pub(super) fn merge(
    socket: &UnixDatagram,
    f: &volume::Fence,
    slug: &str,
    raw: &[u8],
    cookies: &[&str],
) -> Reply {
    if slug != f.slug || !f.maintenance().is_some_and(|h| h.pr_merge()) {
        return not_found();
    }
    let digest = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return not_found(),
        None => return bad_head(),
    };
    let l = browser_discussion::locale(cookies);
    let Some(v) = form(slug, raw) else {
        return bad_view();
    };
    let mut packet = match prepare(f, slug, &digest, &v) {
        Ok(buf) => buf,
        Err(ReadError::Denied) => return browser_denied_lang(l),
        Err(_) => return unavailable(),
    };
    let outcome = repo_pull_open::exchange(socket, &packet, || {
        f.maintenance().is_some_and(|h| h.owner_alive())
    })
    .unwrap_or(Outcome::Uncertain);
    packet.fill(0);
    let url = format!("/r/{slug}/pulls/{}", v.number);
    match outcome {
        Outcome::Merged(n)|Outcome::Existing(n) if n==v.number => (303,url),
        Outcome::Stale => {
            // Re-read the current state and session. Never re-submit with
            // different OIDs from the reviewed pair, even on an exact retry.
            let flags=repo_pages::Features{discussions:true,merge_conflict:true,..Default::default()};
            match repo_pages::page(f,&url,cookies,flags) {
                (200, body)=>(409,body),
                other=>other,
            }
        }
        Outcome::Denied => browser_denied_lang(l),
        Outcome::Busy => answer(503,l.t("Сервер занят. Откройте запрос позже и проверьте его состояние.","Server busy. Reopen the pull request later to check its status.")),
        Outcome::Unavailable => unavailable(),
        _ => answer(503,l.t("Сервер не подтвердил слияние. Проверьте запрос и целевую ветку перед повторной отправкой.","Could not confirm the merge. Check the pull request and target branch before retrying.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_scoped_post_can_reach_merge() {
        let url = "/r/project/pulls/merge";
        assert_eq!(
            owned_fd::lane(url, "POST"),
            Some((owned_fd::Lane::Nested, Some("project")))
        );
        assert!(owned_fd::lane(&format!("{url}?id=1"), "POST").is_none());
        for method in ["GET", "HEAD", "PUT"] {
            assert!(owned_fd::lane(url, method).is_none());
        }
        assert!(!owned_fd::peer_read(url, "POST", "project"));
    }
    #[test]
    fn merge_forms_bind_one_number_and_two_distinct_reviewed_tips() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let raw = format!(
            "csrf={}&slug=project&id=27&expected_source={a}&expected_target={b}",
            "T".repeat(43)
        );
        let v = form("project", raw.as_bytes()).unwrap();
        assert_eq!(
            (v.number, v.source.as_str(), v.target.as_str()),
            (27, a.as_str(), b.as_str())
        );
        assert!(form("elsewhere", raw.as_bytes()).is_none());
        for extra in [
            "&id=27",
            "&target=main",
            "&source=topic",
            "&agent=me",
            "&force=1",
            "&csrf=other",
            "&",
        ] {
            assert!(form("project", format!("{raw}{extra}").as_bytes()).is_none());
        }
        for bad in ["0", "01", "-1", "1+", "2147483648", ""] {
            assert!(form(
                "project",
                raw.replace("id=27", &format!("id={bad}")).as_bytes()
            )
            .is_none());
        }
        for bad in [
            b,
            "0".repeat(40),
            "A".repeat(40),
            "z".repeat(40),
            "a".repeat(39),
        ] {
            assert!(form("project", raw.replace(&a, &bad).as_bytes()).is_none());
        }
        for field in raw.split('&') {
            assert!(form("project", raw.replace(field, "").as_bytes()).is_none());
        }
    }
}
