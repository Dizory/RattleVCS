// SPDX-License-Identifier: MIT
//! Request a PR from a pinned comparison. Both browser PR commands release
//! the read gate before asking the owner for a re-authorized transaction.
use super::*;
use browser_pr::{Open, Outcome};
use rv_git::{BranchPin, CompareMode, ReadError};
use std::os::unix::net::UnixDatagram;

struct Form {
    csrf: String,
    source: String,
    target: String,
    expected_source: String,
    expected_target: String,
    title: String,
    body: String,
    draft: bool,
}

fn form(raw: &[u8]) -> Option<Form> {
    let mut fields = [const { None }; 8];
    for pair in raw.split(|&b| b == b'&') {
        let i = pair.iter().position(|&b| b == b'=')?;
        let (index, max) = match &pair[..i] {
            b"csrf" => (0, 43),
            b"source" => (1, 192),
            b"target" => (2, 192),
            b"expected_source" => (3, 40),
            b"expected_target" => (4, 40),
            b"title" => (5, 240),
            b"body" => (6, 4096),
            b"draft" => (7, 1),
            _ => return None,
        };
        let value = browser_issue::unquote(&pair[i + 1..], max)?;
        if fields[index].replace(value).is_some() {
            return None;
        }
    }
    let [csrf, source, target, from, base, title, body, draft] = fields;
    let (csrf, source, target, from, base) = (csrf?, source?, target?, from?, base?);
    if csrf.len() != 43
        || !csrf.bytes().all(alnum)
        || !rv_git::valid_branch(source.as_bytes())
        || !rv_git::valid_branch(target.as_bytes())
        || source == target
        || from == base
        || !rv_git::hex_id(from.as_bytes())
        || !rv_git::hex_id(base.as_bytes())
    {
        return None;
    }
    Some(Form {
        csrf,
        source,
        target,
        expected_source: from,
        expected_target: base,
        title: field(&title?, false)?,
        body: field(&body?, true)?,
        draft: match draft.as_deref() { None | Some("0") => false, Some("1") => true, _ => return None },
    })
}

pub(super) fn exchange(
    socket: &UnixDatagram,
    bytes: &[u8],
    owner_alive: impl Fn() -> bool,
) -> Option<Outcome> {
    exchange_reply(socket, bytes, owner_alive, Outcome::decode)
}

pub(super) fn exchange_reply<T>(
    socket: &UnixDatagram,
    bytes: &[u8],
    owner_alive: impl Fn() -> bool,
    decode: impl FnOnce(&[u8]) -> Option<T>,
) -> Option<T> {
    // The descriptor loop already polls every 200 ms. A datagram socket
    // doesn't signal EOF when the owner dies. Check the separate lifetime
    // stream on each timeout so our borrowed leases are released promptly.
    let deadline = Instant::now() + Duration::from_secs(12);
    if !owner_alive() || socket.send(bytes).ok()? != bytes.len() {
        return None;
    }
    let mut reply = [0; 6];
    while Instant::now() < deadline {
        match socket.recv(&mut reply) {
            Ok(n) => return decode(&reply[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && owner_alive() =>
            {
                continue
            }
            Err(_) => return None,
        }
    }
    None
}

pub(super) fn csrf_matches(actor: &repo_facts::Actor, csrf: &str) -> bool {
    actor.csrf.len() == 43
        && csrf.len() == 43
        && unsafe { CRYPTO_memcmp(actor.csrf.as_ptr(), csrf.as_ptr(), 43) } == 0
}

pub(super) fn writer<'a>(
    f: &'a volume::Fence,
    slug: &'a str,
    digest: &'a [u8; 32],
    csrf: &str,
) -> Result<git_session::Repository<'a>, ReadError> {
    let repo = git_session::Repository::open(f, slug, digest, Duration::from_secs(4))?;
    if repo.actor.access < 2
        || repo.actor.role == rv_ui::Role::Reader
        || !csrf_matches(&repo.actor, csrf)
    {
        return Err(ReadError::Denied);
    }
    Ok(repo)
}

fn prepare(
    f: &volume::Fence,
    slug: &str,
    digest: &[u8; 32],
    v: &Form,
) -> Result<Vec<u8>, ReadError> {
    let repo = writer(f, slug, digest, &v.csrf)?;
    let data = repo.compare(
        BranchPin {
            name: &v.target,
            tip: &v.expected_target,
        },
        BranchPin {
            name: &v.source,
            tip: &v.expected_source,
        },
        CompareMode::Changes,
        None,
    )?;
    if data.ahead == 0 || !matches!(data.merge_base, rv_git::MergeBase::Unique(_)) {
        return Err(ReadError::Invalid);
    }
    Open {
        digest,
        username: &repo.actor.name,
        csrf: &v.csrf,
        source: &v.source,
        target: &v.target,
        expected_source: &v.expected_source,
        expected_target: &v.expected_target,
        title: &v.title,
        body: &v.body,
        draft: v.draft,
    }
    .encode()
    .ok_or(ReadError::Invalid)
}

pub(super) fn create(
    socket: &UnixDatagram,
    f: &volume::Fence,
    slug: &str,
    raw: &[u8],
    cookies: &[&str],
) -> Reply {
    if slug != f.slug || !f.maintenance().is_some_and(|h| h.pr_open()) {
        return not_found();
    }
    let digest = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return not_found(),
        None => return bad_head(),
    };
    let l = browser_discussion::locale(cookies);
    let Some(v) = form(raw) else {
        return answer(
            400,
            l.t(
                "Проверьте заголовок, описание и ветки. Вернитесь назад, чтобы исправить форму.",
                "Check the title, description and branches. Go back to edit the form.",
            ),
        );
    };
    let outcome = match prepare(f, slug, &digest, &v) {
        Ok(mut packet) => {
            let result = exchange(socket, &packet, || {
                f.maintenance().is_some_and(|h| h.owner_alive())
            })
            .unwrap_or(Outcome::Uncertain);
            packet.fill(0);
            result
        }
        Err(ReadError::Stale) => Outcome::Stale,
        Err(ReadError::Denied) => Outcome::Denied,
        Err(ReadError::TooLarge) => {
            return answer(
                413,
                l.t(
                    "Сравнение превышает лимит предпросмотра.",
                    "Comparison exceeds the preview limit.",
                ),
            )
        }
        Err(ReadError::Invalid) => return bad_view(),
        Err(ReadError::Unavailable) => Outcome::Unavailable,
    };
    match outcome {
        Outcome::Opened(n)|Outcome::Existing(n)=>(303,format!("/r/{slug}/pulls/{n}")),
        Outcome::Stale=>repo_compare::stale_draft(f,slug,&digest,cookies,rv_ui::compare::Draft{
            source:&v.source,target:&v.target,title:&v.title,body:&v.body,draft:v.draft
        }),
        Outcome::Denied=>browser_denied_lang(l),
        Outcome::Limit=>answer(409,l.t("Достигнут лимит запросов на слияние.","The pull request limit has been reached.")),
        Outcome::Busy=>answer(503,l.t("Сервер занят. Вернитесь к форме и попробуйте ещё раз.","Server busy. Go back to the form and try again.")),
        Outcome::Unavailable=>unavailable(),
        Outcome::Uncertain | Outcome::Merged(_) | Outcome::Resolved(_) | Outcome::Updated(_)=>answer(503,l.t(
            "Сервер не подтвердил создание запроса. Проверьте список запросов перед повторной отправкой.",
            "The server could not confirm creation. Check the pull request list before submitting again.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_post_only_and_no_read_only_peer() {
        let url = "/r/project/pulls/create";
        assert_eq!(
            owned_fd::lane(url, "POST"),
            Some((owned_fd::Lane::Nested, Some("project")))
        );
        assert!(owned_fd::lane(&format!("{url}?source=foo"), "POST").is_none());
        for method in ["GET", "HEAD", "PUT"] {
            assert!(owned_fd::lane(url, method).is_none())
        }
        assert!(!owned_fd::peer_read(url, "POST", "project"));
        assert!(!owned_fd::peer_read(url, "GET", "project"));
    }
    #[test]
    fn form_keeps_the_reviewed_tips_and_rejects_repeated_or_excess_fields() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let good=format!("csrf={}&source=work%2Fexample&target=main&expected_source={a}&expected_target={b}&title=+Change+it+&body=One%0D%0ATwo","T".repeat(43));
        let v = form(good.as_bytes()).unwrap();
        assert_eq!(v.source, "work/example");
        assert_eq!(v.title, "Change it");
        assert_eq!(v.body, "One\nTwo");
        assert_eq!(v.expected_source, a);
        assert!(form(good.replace("One%0D%0ATwo", "").as_bytes()).is_some());
        for bad in [
            format!("{good}&merge=1"),
            format!("{good}&target=main"),
            format!("{good}&csrf={}", "t".repeat(43)),
            good.replace(&a, &b),
            good.replace("work%2Fexample", "main"),
            good.replace("+Change+it+", "%0A"),
            good.replace("+Change+it+", "+++"),
            good.replace("One%0D%0ATwo", "%00"),
            good.replace("Change", &"x".repeat(125)),
            good.replace("Two", &"x".repeat(1001)),
            good.replace("expected_target", "other"),
            good.replace("work%2Fexample", "..%2Fmain"),
            good.replace(&a, "deadbeef"),
        ] {
            assert!(form(bad.as_bytes()).is_none());
        }
    }
    #[test]
    fn owner_exchange_restores_the_descriptor_timeout() {
        let (a, b) = UnixDatagram::pair().unwrap();
        let timeout = Some(Duration::from_millis(200));
        a.set_read_timeout(timeout).unwrap();
        let t = std::thread::spawn(move || {
            for reply in [
                Outcome::Opened(6).encode().to_vec(),
                vec![1, 0, 0, 0, 1, 1],
                vec![0],
            ] {
                let mut req = [0; 5];
                assert_eq!(b.recv(&mut req).unwrap(), 5);
                assert_eq!(&req, b"RVPO1");
                b.send(&reply).unwrap();
            }
        });
        let saved = a.read_timeout().unwrap();
        for expect in [Some(Outcome::Opened(6)), None, None] {
            assert_eq!(exchange(&a, b"RVPO1", || true), expect);
            assert_eq!(a.read_timeout().unwrap(), saved);
        }
        t.join().unwrap();
    }
    #[test]
    fn a_lost_owner_never_gets_a_second_publication_request() {
        let (a, b) = UnixDatagram::pair().unwrap();
        a.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
        b.set_nonblocking(true).unwrap();
        let live = std::cell::Cell::new(true);
        assert_eq!(exchange(&a, b"RVPM1", || live.replace(false)), None);
        let mut req = [0; 6];
        assert_eq!(b.recv(&mut req).unwrap(), 5);
        assert_eq!(&req[..5], b"RVPM1");
        assert_eq!(exchange(&a, b"RVPM1", || false), None);
        assert_eq!(
            b.recv(&mut req).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}
