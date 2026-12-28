// SPDX-License-Identifier: MIT
//! Immutable review pages. Only the PR number and a one-based file index
//! come from the URL. The authorized row supplies both names and both OIDs.
use super::*;
use rv_git::{BranchPin, CompareMode, ReadError};
use rv_ui::{
    self as ui,
    code::Oid,
    compare::{Branch, Mode},
    pr::{self, ReviewTab, Reviewed},
};

#[derive(Debug, PartialEq, Eq)]
struct Request<'a> {
    slug: &'a str,
    selection: repo_facts::Page,
    tab: ReviewTab,
    file: Option<usize>,
}

fn parse(path: &str) -> Option<Request<'_>> {
    let (path, query) = path
        .split_once('?')
        .map_or((path, None), |(p, q)| (p, Some(q)));
    let (parent, segment) = path.rsplit_once('/')?;
    let (slug, selection) = repo_facts::parse(parent)?;
    if !matches!(selection, repo_facts::Page::Pulls(Some(_), None, _)) {
        return None;
    }
    let (tab, file) = match (segment, query) {
        ("commits", None) => (ReviewTab::Commits, None),
        ("files", None) => (ReviewTab::Files, None),
        ("files", Some(query)) => {
            let n = copy_lease::decimal(query.strip_prefix("file=")?)?;
            if !(1..=256).contains(&n) {
                return None;
            }
            (ReviewTab::Files, Some((n - 1) as usize))
        }
        _ => return None,
    };
    Some(Request {
        slug,
        selection,
        tab,
        file,
    })
}

pub(super) fn return_target(path: &str) -> bool {
    parse(path).is_some()
}

pub(super) fn page(f: &volume::Fence, path: &str, cookies: &[&str]) -> Reply {
    let Some(Request {
        slug,
        selection,
        tab,
        file,
    }) = parse(path)
    else {
        return bad_view();
    };
    if slug != f.slug {
        return not_found();
    }
    let digest = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return not_found(),
        None => return bad_head(),
    };
    let (repo, data) = match git_session::Repository::pull_page(f, slug, &digest, selection) {
        Ok(value) => value,
        Err(ReadError::Denied) => return not_found(),
        Err(_) => return unavailable(),
    };
    let repo_facts::Data::PullDetail(row, _, _) = &data else {
        return not_found();
    };
    let locale = if browser_discussion::locale(cookies).ru {
        ui::Locale::Ru
    } else {
        ui::Locale::En
    };
    let Some(visible) = repo
        .actor
        .visible
        .iter()
        .map(|name| ui::Slug::from_catalog(name))
        .collect::<Option<Vec<_>>>()
    else {
        return unavailable();
    };
    let Some((chrome, mut scope)) =
        git_session::chrome(&repo.actor, &visible, slug, "", locale, ui::RepoTab::Pulls)
    else {
        return unavailable();
    };
    scope.features.compare = true;
    scope.branch = None;
    let pull = repo_pages::pull(row);
    let render =
        |state| pr::revisions(chrome, scope, pull, tab, state).map_err(|_| ReadError::Unavailable);
    // After FF, the target attests both versions even if the source moved.
    let witness = if row.state == pr::State::Merged && row.merged.as_deref() == Some(&row.src) {
        &row.target
    } else {
        &row.source
    };
    let mode = match tab {
        ReviewTab::Commits => CompareMode::History,
        ReviewTab::Files => CompareMode::Changes,
    };
    let result = repo
        .pull_review(
            BranchPin {
                name: &row.target,
                tip: &row.dst,
            },
            BranchPin {
                name: witness,
                tip: &row.src,
            },
            mode,
            file,
        )
        .and_then(|report| {
            let branch = Branch {
                name: &row.target,
                tip: Oid::from_git(&row.dst).ok_or(ReadError::Unavailable)?,
            };
            let head = Branch {
                name: witness,
                tip: Oid::from_git(&row.src).ok_or(ReadError::Unavailable)?,
            };
            repo_compare::with_review(&report, branch, head, Mode::Changes, file, |review| {
                pr::revisions(
                    chrome,
                    scope,
                    pull,
                    tab,
                    Reviewed::Available {
                        review,
                        head_current: report.head_current,
                    },
                )
                .map_err(|_| ReadError::Unavailable)
            })
        });
    let reply = match result {
        Ok(body) if body.len() <= repo_pages::MAX_CODE_PAGE => (200, body),
        Err(ReadError::Denied) => return not_found(),
        Err(ReadError::Invalid) => return bad_view(),
        Err(ReadError::Unavailable) => return unavailable(),
        other => {
            let (code, state) = if matches!(other, Err(ReadError::Stale)) {
                (409, Reviewed::Missing)
            } else {
                (413, Reviewed::Limited)
            };
            match render(state) {
                Ok(body) if body.len() <= browser_issue::MAX_PAGE => (code, body),
                _ => return unavailable(),
            }
        }
    };
    match repo.authorized() {
        Some(true) => reply,
        Some(false) => not_found(),
        None => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_registered_pull_and_canonical_optional_index() {
        for path in [
            "/r/demo/pulls/42/commits",
            "/r/demo/pulls/42/files",
            "/r/demo/pulls/42/files?file=256",
        ] {
            let req = parse(path).unwrap();
            assert_eq!(req.slug, "demo");
            assert_eq!(req.file, path.contains('?').then_some(255));
            assert_eq!(frontend::target(path), path);
            assert_eq!(
                owned_fd::lane(path, "GET"),
                Some((owned_fd::Lane::Nested, Some("demo")))
            );
            assert!(!owned_fd::peer_read(path, "GET", "demo"));
            assert!(owned_fd::lane(path, "POST").is_none());
        }
        for suffix in [
            "files",
            "0/files",
            "01/commits",
            "1/files/",
            "1/files?",
            "1/files?file=0",
            "1/files?file=257",
            "1/files?file=01",
            "1/files?file=1&file=2",
            "1/files?source=other",
            "1/commits?file=1",
            "1/commits?oid=abc",
            "2147483648/files",
            "1/files?file=1#patch",
        ] {
            let path = format!("/r/demo/pulls/{suffix}");
            assert!(parse(&path).is_none(), "{suffix}");
            assert_ne!(frontend::target(&path), path);
        }
    }
}
