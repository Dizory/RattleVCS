// SPDX-License-Identifier: MIT
//! Immutable review pages. The URL names a PR, a one-based file index and
//! optionally one changed line. Only the authorized row supplies Git IDs.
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
    line: Option<pr::Line>,
}

fn parse(path: &str) -> Option<Request<'_>> {
    let (path, query) = path
        .split_once('?')
        .map_or((path, None), |(p, q)| (p, Some(q)));
    let (parent, segment) = path.rsplit_once('/')?;
    let (slug, selection) = repo_facts::parse(parent)?;
    let repo_facts::Page::Pulls(Some(number), None, _) = selection else {
        return None;
    };
    let mut line = None;
    let (tab, file) = match (segment, query) {
        ("commits", None) => (ReviewTab::Commits, None),
        ("files", None) => (ReviewTab::Files, None),
        ("files", Some(query)) if query.contains('&') => {
            let selected = pr::Line::parse(query)?;
            line = Some(selected);
            (ReviewTab::Files, Some(selected.index()))
        }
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
        selection: if tab == ReviewTab::Files {
            repo_facts::Page::PullFiles(number)
        } else {
            selection
        },
        tab,
        file,
        line,
    })
}

pub(super) fn return_target(path: &str) -> bool {
    parse(path).is_some()
}

/// Resolve the submitted position using only the authorized PR and Git snapshot.
/// No path, URL, branch or commit ID from the form is trusted for the header.
pub(super) fn checked_note(
    f: &volume::Fence,
    digest: &[u8; 32],
    csrf: &str,
    number: i64,
    line: pr::Line,
) -> Result<(String, String, String), ReadError> {
    let slug = f.slug.as_str();
    let id = number
        .try_into()
        .ok()
        .and_then(std::num::NonZeroU32::new)
        .ok_or(ReadError::Invalid)?;
    let selection = repo_facts::Page::Pulls(Some(id), None, Default::default());
    let (repo, data) = git_session::Repository::pull_page(f, slug, digest, selection)?;
    if !repo_pull_open::csrf_matches(&repo.actor, csrf) {
        return Err(ReadError::Denied);
    }
    let repo_facts::Data::PullDetail(row, _, _) = data else {
        return Err(ReadError::Denied);
    };
    if row.state != pr::State::Open || row.publication != pr::Publication::None {
        return Err(ReadError::Stale);
    }
    let report = repo.pull_review(
        BranchPin {
            name: &row.target,
            tip: &row.dst,
        },
        BranchPin {
            name: &row.source,
            tip: &row.src,
        },
        CompareMode::Changes,
        Some(line.index()),
    )?;
    let file = report
        .files
        .as_ref()
        .and_then(|files| files.get(line.index()))
        .ok_or(ReadError::Invalid)?;
    let patch = report
        .patch
        .as_ref()
        .map(repo_commit::patch)
        .ok_or(ReadError::Invalid)?;
    let slug = ui::Slug::from_catalog(slug).ok_or(ReadError::Denied)?;
    let prefix = line
        .checked_prefix(slug, repo_pages::pull(&row).id, &file.path, patch)
        .ok_or(ReadError::Invalid)?;
    match repo.authorized() {
        Some(true) => Ok((prefix, row.src, row.dst)),
        Some(false) => Err(ReadError::Denied),
        None => Err(ReadError::Unavailable),
    }
}

pub(super) fn page(f: &volume::Fence, path: &str, cookies: &[&str], owner: bool) -> Reply {
    let Some(Request {
        slug,
        selection,
        tab,
        file,
        line,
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
    let repo_facts::Data::PullDetail(row, comments, _) = &data else {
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
    let replies: Vec<_> = comments.iter().map(repo_pages::pull_comment).collect();
    let can_comment = owner
        && row.publication == pr::Publication::None
        && f.maintenance().is_some_and(|h| h.pr_open());
    let render =
        |state| pr::revisions(chrome, scope, pull, tab, state).map_err(|_| ReadError::Unavailable);
    // Both FF and a two-parent commit make the reviewed source reachable
    // from the target. The reader still proves both exact pins on every GET.
    let witness = if row.state == pr::State::Merged && row.merged.is_some() {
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
                        lines: pr::ReviewLines {
                            selected: line,
                            comments: &replies,
                            can_comment,
                        },
                    },
                )
                .map_err(|_| {
                    if line.is_some() {
                        ReadError::Invalid
                    } else {
                        ReadError::Unavailable
                    }
                })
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
        for side in ["L1", "R100000"] {
            let path = format!("/r/demo/pulls/42/files?file=2&line={side}");
            let req = parse(&path).unwrap();
            assert_eq!(req.file, Some(1));
            assert_eq!(req.line.unwrap().query(), format!("file=2&line={side}"));
            assert_eq!(frontend::target(&path), path);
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
            "1/files?line=R1",
            "1/files?file=1&line=R1&file=1",
            "1/files?file=01&line=L1",
            "1/files?file=1&line=0",
            "1/files?file=1&line=R01",
            "1/files?file=1&line=R1&extra=1",
            "1/files?file=1&line=R1#R1",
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
