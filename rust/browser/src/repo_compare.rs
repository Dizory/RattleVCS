// SPDX-License-Identifier: MIT
//! Compare advertised branch tips under one authenticated publication gate.
use super::*;
use rv_git::{BranchPin, CompareMode, ReadError};
use rv_ui::{
    self as ui,
    code::{Commit, Oid},
    compare::{self, Branch, Fork, Mode, State},
};

#[derive(Default)]
struct Request<'a> {
    base: Option<String>,
    head: Option<String>,
    expected: Option<(&'a str, &'a str)>,
    mode: Option<Mode>,
    file: Option<usize>,
    new: bool,
    draft: Option<compare::Draft<'a>>,
}

fn branch(value: &str) -> Option<String> {
    let name = browser_issue::unquote(value.as_bytes(), 192)?;
    rv_git::valid_branch(name.as_bytes()).then_some(name)
}

fn parse(query: Option<&str>) -> Option<Request<'_>> {
    let mut r = Request::default();
    let Some(query) = query else {
        return Some(r);
    };
    let (mut base, mut head) = (None, None);
    let mut swap = false;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        match key {
            "base" if r.base.is_none() => r.base = Some(branch(value)?),
            "head" if r.head.is_none() => r.head = Some(branch(value)?),
            "new" if !r.new && value == "1" => r.new = true,
            "swap" if !swap && value == "1" => swap = true,
            "expected_base" if base.is_none() && rv_git::hex_id(value.as_bytes()) => {
                base = Some(value)
            }
            "expected_head" if head.is_none() && rv_git::hex_id(value.as_bytes()) => {
                head = Some(value)
            }
            "mode" if r.mode.is_none() => {
                r.mode = Some(match value {
                    "changes" => Mode::Changes,
                    "tips" => Mode::Tips,
                    _ => return None,
                })
            }
            "file"
                if r.file.is_none()
                    && value.len() <= 3
                    && !value.starts_with('0')
                    && value.bytes().all(|b| b.is_ascii_digit()) =>
            {
                let n = value.parse::<usize>().ok()?;
                if !(1..=256).contains(&n) {
                    return None;
                }
                r.file = Some(n - 1);
            }
            _ => return None,
        }
    }
    // A file number has meaning only within the exact pair and diff mode.
    match (base, head) {
        (Some(b), Some(h)) if r.base.is_some() && r.head.is_some() => r.expected = Some((b, h)),
        (None, None) if r.file.is_none() && !r.new => (),
        _ => return None,
    }
    // Swapping submits the current picker values, even after an unsaved
    // selection. Never reinterpret an existing pinned patch in reverse.
    if swap {
        if r.expected.is_some() || r.base.is_none() || r.head.is_none() {
            return None;
        }
        std::mem::swap(&mut r.base, &mut r.head);
    }
    Some(r)
}

/// The locale form returns only to a validated same-repository GET.
pub(super) fn return_target(src: &str) -> bool {
    src.len() <= 1024
        && src.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'?' | b'=' | b'%' | b'&')
        })
        && parse(src.split_once('?').map(|(_, q)| q)).is_some()
}

pub(super) fn diff_return(query: Option<&str>) -> bool {
    parse(query).is_some_and(|request| request.expected.is_some())
}

type Refs = [(String, String)];

fn pair<'a>(
    r: &Request<'_>,
    refs: &'a Refs,
) -> Result<Option<(Branch<'a>, Branch<'a>)>, ReadError> {
    let missing = if r.expected.is_some() {
        ReadError::Stale
    } else {
        ReadError::Invalid
    };
    if refs.is_empty() {
        return if r.base.is_none() && r.head.is_none() {
            Ok(None)
        } else {
            Err(missing)
        };
    }
    let find = |name: &str| {
        let (name, id) = refs.iter().find(|(b, _)| b == name).ok_or(missing)?;
        Ok(Branch {
            name: name.as_str(),
            tip: Oid::from_git(id).ok_or(ReadError::Unavailable)?,
        })
    };
    let base_name = r
        .base
        .as_deref()
        .or_else(|| refs.iter().any(|(b, _)| b == "main").then_some("main"))
        .or_else(|| {
            refs.iter()
                .find(|(b, _)| Some(b.as_str()) != r.head.as_deref())
                .map(|(b, _)| b.as_str())
        })
        .unwrap_or(&refs[0].0);
    let base = find(base_name)?;
    let head_name = r
        .head
        .as_deref()
        .or_else(|| {
            refs.iter()
                .find(|(b, _)| b != base.name)
                .map(|(b, _)| b.as_str())
        })
        .unwrap_or(base.name);
    let head = find(head_name)?;
    if r.expected
        .is_some_and(|pins| pins != (base.tip.as_str(), head.tip.as_str()))
    {
        return Err(ReadError::Stale);
    }
    Ok(Some((base, head)))
}

fn render(
    repo: &git_session::Repository<'_>,
    chrome: ui::Chrome<'_>,
    scope: ui::RepoChrome<'_>,
    refs: &Refs,
    req: &Request<'_>,
) -> Result<String, ReadError> {
    let show = |state| compare::render(chrome, scope, state).map_err(|_| ReadError::Unavailable);
    if req.draft.is_some() && refs.len() < 2 {
        return Err(ReadError::Stale);
    }
    let Some((base, head)) = pair(req, refs)? else {
        return show(State::Empty);
    };
    if refs.len() == 1 {
        if req.file.is_some() {
            return Err(ReadError::Invalid);
        }
        return show(State::Single {
            branch: head,
            can_push: repo.actor.access >= 2 && repo.actor.role != ui::Role::Reader,
        });
    }
    let mode = req.mode.unwrap_or(Mode::Changes);
    let data = repo.compare(
        BranchPin {
            name: base.name,
            tip: base.tip.as_str(),
        },
        BranchPin {
            name: head.name,
            tip: head.tip.as_str(),
        },
        match (mode, repo.previews_merges()) {
            (Mode::Changes, true) => CompareMode::ChangesWithMerge,
            (Mode::Tips, true) => CompareMode::TipsWithMerge,
            (Mode::Changes, false) => CompareMode::Changes,
            (Mode::Tips, false) => CompareMode::Tips,
        },
        req.file,
    )?;
    let branches: Vec<_> = refs.iter().map(|(name, _)| name.as_str()).collect();
    let pull = repo.pull_action(head.name, base.name, req.new)?;
    with_review(&data, base, head, mode, req.file, |review| {
        let pull = match req.draft {
            None => pull,
            Some(draft)
                if matches!(pull, compare::Pull::Compose(None))
                    && data.ahead > 0
                    && matches!(review.fork, Fork::Unique(_)) =>
            {
                compare::Pull::Compose(Some(draft))
            }
            Some(_) => return Err(ReadError::Stale),
        };
        compare::render(
            chrome,
            scope,
            State::Compared {
                branches: &branches,
                review: compare::Review { pull, ..review },
            },
        )
        .map_err(|_| ReadError::Unavailable)
    })
}

/// Keep borrowed UI slices scoped to a single rendering call, for both
/// live comparisons and the immutable pair from an authorized PR.
pub(super) fn with_review(
    data: &rv_git::BranchComparison,
    base: Branch<'_>,
    head: Branch<'_>,
    mode: Mode,
    file: Option<usize>,
    show: impl FnOnce(compare::Review<'_>) -> Result<String, ReadError>,
) -> Result<String, ReadError> {
    let fork = match &data.merge_base {
        rv_git::MergeBase::Unique(id) => {
            Fork::Unique(Oid::from_git(id).ok_or(ReadError::Unavailable)?)
        }
        rv_git::MergeBase::Unrelated => Fork::Unrelated,
        rv_git::MergeBase::Ambiguous => Fork::Ambiguous,
    };
    let commits: Vec<_> = data
        .commits
        .iter()
        .map(|c| {
            let oid = Oid::from_git(&c.oid).ok_or(ReadError::Unavailable)?;
            Ok((
                Commit {
                    oid,
                    subject: &c.subject,
                },
                c.linkable,
            ))
        })
        .collect::<Result<_, ReadError>>()?;
    let files = data.files.as_deref().map(repo_commit::changes);
    show(compare::Review {
        pull: compare::Pull::None,
        base,
        head,
        mode,
        fork,
        ahead: data.ahead,
        behind: data.behind,
        merge: data.merge.as_ref().map(|plan| match plan {
            rv_git::MergePreview::Clean { .. } => compare::MergeCheck::Clean,
            rv_git::MergePreview::Conflicts { count, .. } => compare::MergeCheck::Conflicts(*count),
            rv_git::MergePreview::Limited(_) | rv_git::MergePreview::Unsupported => {
                compare::MergeCheck::Unsupported
            }
        }),
        commits: &commits,
        files: files.as_deref(),
        selected: file.unwrap_or(0),
        patch: data.patch.as_ref().map(repo_commit::patch),
    })
}

pub(super) fn page(f: &volume::Fence, slug: &str, query: Option<&str>, cookies: &[&str]) -> Reply {
    let Some(req) = parse(query) else {
        return bad_view();
    };
    let digest = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return not_found(),
        None => return bad_head(),
    };
    response(f, slug, &digest, cookies, req)
}

pub(super) fn stale_draft(
    f: &volume::Fence,
    slug: &str,
    digest: &[u8; 32],
    cookies: &[&str],
    draft: compare::Draft<'_>,
) -> Reply {
    // Restore the text only for the same pair. The new form carries *current*
    // tips and requires a separate submission after the user reviews them.
    let req = Request {
        base: Some(draft.target.into()),
        head: Some(draft.source.into()),
        new: true,
        draft: Some(draft),
        ..Default::default()
    };
    response(f, slug, digest, cookies, req)
}

fn response(
    f: &volume::Fence,
    slug: &str,
    digest: &[u8; 32],
    cookies: &[&str],
    req: Request<'_>,
) -> Reply {
    let repo = match git_session::Repository::open(f, slug, digest, Duration::from_secs(4)) {
        Ok(v) => v,
        Err(ReadError::Denied) => return not_found(),
        Err(_) => return unavailable(),
    };
    let l = browser_discussion::locale(cookies);
    let locale = if l.ru { ui::Locale::Ru } else { ui::Locale::En };
    let Some(visible) = repo
        .actor
        .visible
        .iter()
        .map(|s| ui::Slug::from_catalog(s))
        .collect::<Option<Vec<_>>>()
    else {
        return unavailable();
    };
    let Some((mut chrome, scope)) =
        git_session::chrome(&repo.actor, &visible, slug, "", locale, ui::RepoTab::Pulls)
    else {
        return unavailable();
    };
    chrome.diff_layout = frontend::diff_layout(cookies);
    if req.draft.is_some() && repo.actor.access < 2 {
        return not_found();
    }
    let rendered = repo
        .branches()
        .and_then(|refs| render(&repo, chrome, scope, &refs, &req));
    let result = if let Some(draft) = req.draft {
        // If a ref disappeared, no unique base remains or the new diff is
        // too large for a 409 page, keep the draft without a submit action.
        let restored = match rendered {
            Ok(html) if html.len() <= browser_issue::MAX_PAGE => Ok(html),
            Err(ReadError::Denied) => return not_found(),
            Err(ReadError::Unavailable) => return unavailable(),
            _ => compare::render(chrome, scope, State::Draft(draft)),
        };
        match restored {
            Ok(html) if html.len() <= browser_issue::MAX_PAGE => (409, html),
            _ => return unavailable(),
        }
    } else {
        match rendered{
        Ok(html) if html.len() <= repo_pages::MAX_CODE_PAGE => (200, html),
        Err(ReadError::Stale) => match compare::render(chrome, scope, State::Moved) {
            Ok(html) => (409, html),
            Err(_) => return unavailable(),
        },
        Ok(_) | Err(ReadError::TooLarge) => answer(
            413,
            l.t(
                "Сравнение превышает лимит предпросмотра. Сравните ветки в локальном клоне.",
                "Comparison exceeds the preview limit. Compare these branches in a local clone.",
            ),
        ),
        Err(ReadError::Invalid | ReadError::Denied) => return not_found(),
        Err(ReadError::Unavailable) => return unavailable(),
        }
    };
    match repo.authorized() {
        Some(true) => result,
        Some(false) => not_found(),
        None => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_route_requires_primary_repository_and_get() {
        let path = "/r/parts/compare?head=feature%2Fcam";
        for url in [path, "/r/parts/compare"] {
            assert_eq!(
                owned_fd::lane(url, "GET"),
                Some((owned_fd::Lane::Nested, Some("parts")))
            );
            assert!(!owned_fd::peer_read(url, "GET", "parts"));
            for method in ["POST", "PUT", "HEAD"] {
                assert!(owned_fd::lane(url, method).is_none());
            }
            assert_eq!(frontend::target(url), url);
        }
        for url in [
            "/r/parts/compare/",
            "/r/parts/compare/extra",
            "/r/parts/compare#fragment",
        ] {
            assert!(owned_fd::lane(url, "GET").is_none());
        }
    }

    #[test]
    fn numbered_files_and_locale_returns_are_bound_to_advertised_tips() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let pin = format!("base=main&head=feature%2Fcam&expected_base={a}&expected_head={b}");
        let query = format!("{pin}&mode=tips&file=2");
        assert!(parse(Some(&format!("{pin}&new=1"))).unwrap().new);
        let req = parse(Some(&query)).unwrap();
        assert_eq!(req.file, Some(1));
        assert!(req.mode == Some(Mode::Tips));
        let url = format!("/r/parts/compare?{query}");
        assert_eq!(frontend::target(&url), url);
        let mut refs = vec![
            ("feature/cam".into(), b.clone()),
            ("main".into(), a.clone()),
        ];
        let (base, head) = pair(&req, &refs).unwrap().unwrap();
        assert_eq!((base.name, head.name), ("main", "feature/cam"));
        let swap = parse(Some("base=main&swap=1&head=feature%2Fcam&mode=tips")).unwrap();
        let (base, head) = pair(&swap, &refs).unwrap().unwrap();
        assert_eq!((base.name, head.name), ("feature/cam", "main"));
        assert!(parse(Some(&format!("{pin}&swap=1"))).is_none());
        assert!(parse(Some("base=main&head=other&swap=1&swap=1")).is_none());
        let (base, head) = pair(&parse(None).unwrap(), &refs).unwrap().unwrap();
        assert_eq!((base.name, head.name), ("main", "feature/cam"));
        refs[0].1 = a;
        assert!(matches!(pair(&req, &refs), Err(ReadError::Stale)));
        refs.remove(0);
        assert!(matches!(pair(&req, &refs), Err(ReadError::Stale)));
        assert!(matches!(
            pair(&parse(Some("head=missing")).unwrap(), &refs),
            Err(ReadError::Invalid)
        ));
        for value in [
            "",
            "head=HEAD",
            "base=",
            "head=a%252Fb",
            "base=../repo",
            "file=1",
            "new=1",
            &format!("{pin}&new=1&new=1"),
            &format!("{pin}&new=0"),
            "mode=three",
            "mode=tips&mode=tips",
            "head=a&head=b",
            "base=main&file=1",
            "head=foo%0D%0Abar",
            "head=//external",
            "file=2&head=main",
            "unknown=1",
            &format!("head=x&expected_head={b}"),
            &format!("expected_base={b}&expected_head={b}"),
            &format!("{pin}&file=01"),
            &format!("{pin}&file=0"),
            &format!("{pin}&file=257"),
            &format!("{pin}&file=1&file=2"),
            &format!("{pin}&expected_head={b}"),
        ] {
            assert!(parse(Some(value)).is_none(), "{value}");
            let src = format!("/r/parts/compare?{value}");
            assert_ne!(frontend::target(&src), src);
        }
    }
}
