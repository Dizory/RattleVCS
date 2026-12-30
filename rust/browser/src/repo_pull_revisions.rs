// SPDX-License-Identifier: MIT
//! Immutable review pages. The URL names a PR, a one-based file index and
//! optionally one recorded revision and one changed line. The authorized row
//! and verified revision history supply Git IDs.
use super::*;
use repo_pull_versions::review_pair;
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
    revision: Option<u32>,
    tab: ReviewTab,
    file: Option<usize>,
    line: Option<pr::Line>,
}

fn parse(path: &str) -> Option<Request<'_>> {
    let (path, query) = path
        .split_once('?')
        .map_or((path, None), |(p, q)| (p, Some(q)));
    let interval = path
        .strip_prefix("/r/")?
        .split_once('/')
        .and_then(|(_, op)| owned_fd::review_span(op));
    let (parent, segment) = if interval.is_some() {
        (path.rsplit_once("/since/")?.0, "since")
    } else {
        path.rsplit_once('/')?
    };
    let ((slug, selection), revision) = match repo_facts::parse(parent) {
        Some(parsed) => (parsed, None),
        None => {
            let (pull, version) = parent.rsplit_once("/revisions/")?;
            (
                repo_facts::parse(pull)?,
                Some(repo_pull_versions::number(version)?),
            )
        }
    };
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
        ("files" | "updates" | "incoming" | "since", query) => {
            let tab = match segment {
                "files" => ReviewTab::Files,
                "incoming" => ReviewTab::Incoming,
                "updates" if revision.is_some() => ReviewTab::Update,
                "since" => {
                    let (start, source) = interval?;
                    ReviewTab::Range { start, source }
                }
                _ => return None,
            };
            let file = if let Some(raw) = query {
                let n = copy_lease::decimal(raw.strip_prefix("file=")?)?;
                if !(1..=256).contains(&n) {
                    return None;
                }
                Some((n - 1) as usize)
            } else {
                None
            };
            (tab, file)
        }
        _ => return None,
    };
    Some(Request {
        slug,
        // Both views render the complete review bar, even when the discussion
        // has more than one page. Other read-only diffs do not need all replies.
        selection: if matches!(tab, ReviewTab::Files | ReviewTab::Commits) {
            repo_facts::Page::PullFiles(number)
        } else {
            selection
        },
        revision,
        tab,
        file,
        line,
    })
}

pub(super) fn return_target(path: &str) -> bool {
    parse(path).is_some()
}

pub(super) fn viewed_index(path: &str) -> Option<usize> {
    let request = parse(path)?;
    if request.tab != ReviewTab::Files {
        return None;
    }
    request.file
}

pub(super) fn diff_anchor(path: &str) -> Option<&str> {
    let request = parse(path)?;
    if request.tab == ReviewTab::Commits {
        return None;
    }
    if request.line.is_some() {
        let (_, anchor) = path.split_once("&line=")?;
        return Some(anchor);
    }
    Some("patch")
}

/// Resolve the submitted position using only the authorized PR and Git snapshot.
/// No path, URL, branch or commit ID from the form is trusted for the header.
pub(super) fn checked_note(
    f: &volume::Fence,
    digest: &[u8; 32],
    csrf: &str,
    number: i64,
    line: pr::Line,
    revision: Option<u32>,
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
    let history = if revision.is_some() {
        repo_pull_versions::history(f, &row)?
    } else {
        Vec::new()
    };
    let (source, target) = review_pair(&row, &history, revision).ok_or(ReadError::Stale)?;
    let report = repo.pull_review(
        BranchPin {
            name: &row.target,
            tip: target,
        },
        BranchPin {
            name: &row.source,
            tip: source,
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
        .versioned_prefix(slug, repo_pages::pull(&row).id, &file.path, patch, revision)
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
        revision,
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
    let recorded = repo_pull_versions::historical_witnesses(f, row);
    let verified = recorded.is_ok();
    let (history, squash, archives) = match recorded {
        Ok(history) => history,
        Err(_) if revision.is_none() => (Vec::new(), false, [None; 2]),
        Err(ReadError::Denied) => return not_found(),
        Err(_) => return unavailable(),
    };
    let Some((source, target)) = review_pair(row, &history, revision) else {
        return not_found();
    };
    let Some(updates) = repo_pull_versions::updates(&history) else {
        return unavailable();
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
    let Some((mut chrome, mut scope)) =
        git_session::chrome(&repo.actor, &visible, slug, "", locale, ui::RepoTab::Pulls)
    else {
        return unavailable();
    };
    scope.features.compare = true;
    scope.branch = None;
    chrome.diff_layout = frontend::diff_layout(cookies);
    let pull = repo_pages::pull(row);
    let replies: Vec<_> = comments.iter().map(repo_pages::pull_comment).collect();
    let can_comment = owner
        && matches!(tab, ReviewTab::Commits | ReviewTab::Files)
        && row.publication == pr::Publication::None
        && f.maintenance().is_some_and(|h| h.pr_open());
    // A prior revision may still accept line replies. An overall decision
    // must describe the full, current pair seen in the owner's Git snapshot.
    let can_review = can_comment
        && verified
        && row.state == pr::State::Open
        && row.count < 128
        && source != target
        && revision == history.last().map(|v| v.number)
        && match repo.branches() {
            Ok(branches) => {
                let current =
                    |name: &str, tip: &str| branches.iter().any(|(b, id)| b == name && id == tip);
                current(&row.source, source) && current(&row.target, target)
            }
            Err(ReadError::Denied) => return not_found(),
            Err(_) => false,
        };
    let last_review = if verified && matches!(tab, ReviewTab::Files | ReviewTab::Commits) {
        repo_pull_versions::last_review(row, &history, &repo.actor.name, &replies)
    } else {
        None
    };
    let versions = || pr::Versions {
        selected: revision,
        updates: &updates,
        last_review,
    };
    let render = |state| {
        pr::versioned_revisions(chrome, scope, pull, tab, state, versions())
            .map_err(|_| ReadError::Unavailable)
    };
    // With squash, the original source remains reachable through the source
    // branch. Other merge results carry it in the target's ancestry.
    let witness = if !squash && row.state == pr::State::Merged && row.merged.is_some() {
        &row.target
    } else {
        &row.source
    };
    // A single update or a wider range compares two witnessed versions
    // of one branch. Do not mix the target's work into the source diff.
    let (mode, base_name, head_name, target, source) = match tab {
        ReviewTab::Commits => (CompareMode::History, &row.target, witness, target, source),
        ReviewTab::Files => (CompareMode::Changes, &row.target, witness, target, source),
        // Show only target-side changes since the fork. Never offer to
        // open a reverse PR, mark files viewed or comment on this diff.
        ReviewTab::Incoming => (CompareMode::Changes, witness, &row.target, source, target),
        ReviewTab::Update | ReviewTab::Range { .. } => {
            let Some(previous) = revision.and_then(|n| n.checked_sub(1)) else {
                return bad_view();
            };
            let start = match tab {
                ReviewTab::Range { start, .. } => start,
                _ => previous,
            };
            let Some((old_source, old_target)) =
                review_pair(row, &history, (start > 0).then_some(start))
            else {
                return not_found();
            };
            let on_source = match tab {
                ReviewTab::Range { source, .. } => source,
                _ => old_source != source,
            };
            match on_source {
                true if old_source != source => {
                    (CompareMode::Changes, witness, witness, old_source, source)
                }
                false if old_target != target => (
                    CompareMode::Changes,
                    &row.target,
                    &row.target,
                    old_target,
                    target,
                ),
                _ => return not_found(),
            }
        }
    };
    let result = repo
        .archived_review(
            BranchPin {
                name: base_name,
                tip: target,
            },
            BranchPin {
                name: head_name,
                tip: source,
            },
            mode,
            file,
            [base_name,head_name].map(|name| archives[usize::from(name == &row.target)]),
        )
        .and_then(|report| {
            if matches!(tab, ReviewTab::Update | ReviewTab::Range { .. })
                && !matches!(&report.merge_base, rv_git::MergeBase::Unique(id) if id == target)
            {
                return Err(ReadError::Stale);
            }
            let branch = Branch {
                name: base_name,
                tip: Oid::from_git(target).ok_or(ReadError::Unavailable)?,
            };
            let head = Branch {
                name: head_name,
                tip: Oid::from_git(source).ok_or(ReadError::Unavailable)?,
            };
            repo_compare::with_review(&report, branch, head, Mode::Changes, file, |review| {
                pr::versioned_revisions(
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
                            can_review: can_review && report.head_current,
                            can_manage: repo.actor.access >= 2
                                && (tab != ReviewTab::Incoming
                                    || (owner
                                        && verified
                                        && f.maintenance().is_some_and(|h| h.pr_merge_commit()))),
                            viewed: viewed::for_page(cookies, chrome.session.actor.name, path),
                        },
                    },
                    versions(),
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
            "/r/demo/pulls/42/incoming",
            "/r/demo/pulls/42/incoming?file=256",
        ] {
            let req = parse(path).unwrap();
            assert_eq!(req.slug, "demo");
            assert_eq!(req.revision, None);
            assert_eq!(req.file, path.contains('?').then_some(255));
            if path.contains("/incoming") {
                assert_eq!(viewed_index(path), None);
                assert_eq!(diff_anchor(path), Some("patch"));
                assert_eq!(req.tab, ReviewTab::Incoming);
            }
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
            "1/incoming?file=1&line=R1",
            "1/incoming?file=0",
            "1/incoming?head=main",
            "1/incoming?file=1&file=2",
        ] {
            let path = format!("/r/demo/pulls/{suffix}");
            assert!(parse(&path).is_none(), "{suffix}");
            assert_ne!(frontend::target(&path), path);
        }
    }

    #[test]
    fn stable_comparison_links_carry_no_actor_path_or_git_id() {
        for (suffix, start, source, index) in [
            ("1/since/original/source", 0, true, None),
            ("2/since/1/target?file=1", 1, false, Some(0)),
            ("32/since/31/source?file=256", 31, true, Some(255)),
        ] {
            let path = format!("/r/since/pulls/4/revisions/{suffix}");
            let selection = parse(&path).unwrap();
            assert_eq!(selection.tab, ReviewTab::Range { start, source });
            assert_eq!(selection.file, index);
            assert_eq!(selection.line, None);
            assert_eq!(frontend::target(&path), path);
            assert_eq!(diff_anchor(&path), Some("patch"));
            assert_eq!(viewed_index(&path), None);
            assert_eq!(
                owned_fd::lane(&path, "GET"),
                Some((owned_fd::Lane::Nested, Some("since")))
            );
            assert!(owned_fd::lane(&path, "POST").is_none());
            assert!(!owned_fd::peer_read(&path, "GET", "since"));
        }
        for suffix in [
            "1/since/0/source",
            "1/since/1/target",
            "1/since/2/source",
            "2/since/01/target",
            "33/since/1/source",
            "1/since/@me/source",
            "2/since/1/base",
            "2/since/1/source/",
            "2/since/1/target?file=1&line=R1",
            "2/since/1/target?file=01",
            "2/since/1/source?file=0",
            "2/since/1/source?file=257",
            "2/since/1/target?oid=abc",
            "2/since/1/target?file=1&file=2",
            "2/since/1/source?from=main",
        ] {
            assert!(
                parse(&format!("/r/demo/pulls/4/revisions/{suffix}")).is_none(),
                "{suffix}"
            );
        }
        assert!(!return_target("/r/demo/pulls/4/since/original/source"));
        for tab in ["files", "commits"] {
            let page = parse(&format!("/r/demo/pulls/4/revisions/3/{tab}"))
                .unwrap()
                .selection;
            assert!(matches!(page, repo_facts::Page::PullFiles(_)));
        }
    }

    #[test]
    fn revision_urls_accept_only_canonical_versions_and_tab_options() {
        for (path, revision, tab, file) in [
            ("1/commits", 1, ReviewTab::Commits, None),
            ("32/files", 32, ReviewTab::Files, None),
            ("1/updates", 1, ReviewTab::Update, None),
            ("2/updates?file=3", 2, ReviewTab::Update, Some(2)),
            ("1/incoming", 1, ReviewTab::Incoming, None),
            ("2/incoming?file=3", 2, ReviewTab::Incoming, Some(2)),
            ("1/files?file=256", 1, ReviewTab::Files, Some(255)),
            ("2/files?file=1&line=R1", 2, ReviewTab::Files, Some(0)),
        ] {
            let path = format!("/r/demo/pulls/42/revisions/{path}");
            let req = parse(&path).unwrap();
            assert_eq!(req.revision, Some(revision));
            assert_eq!(req.tab, tab);
            assert_eq!(req.file, file);
            assert!(return_target(&path));
        }
        assert!(return_target("/r/revisions/pulls/42/files"));
        for path in [
            "0/files",
            "01/files",
            "33/files",
            "+1/files",
            "a/files",
            "1/revisions/2/files",
            "1/updates?file=1&line=R1",
            "1/incoming?file=1&line=R1",
            "1/files?file=1&line=R01",
            "1/commits?file=1",
        ] {
            assert!(!return_target(&format!(
                "/r/demo/pulls/42/revisions/{path}"
            )));
        }
    }
}
