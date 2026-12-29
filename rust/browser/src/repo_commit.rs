// SPDX-License-Identifier: MIT
//! Authenticated commit details and file versions on a pinned branch.
use super::*;
use rv_git::{CommitReport, FileContent, FileHistory, FilePatch, ReadError};
use rv_ui::{
    self as ui,
    code::{Commit, Oid},
    commit::{self, Change, Patch, Review},
    file_history as history,
};

struct Request<'a> {
    oid: Option<&'a str>,
    branch: String,
    tip: &'a str,
    file: Option<usize>,
    path: Option<String>,
    base: Option<&'a str>,
    revision: Option<&'a str>,
    blame: Option<usize>,
    layout: commit::Layout,
}

fn parse<'a>(oid: Option<&'a str>, query: &'a str) -> Option<Request<'a>> {
    if oid.is_some_and(|id| !rv_git::hex_id(id.as_bytes())) {
        return None;
    }
    let (mut branch, mut tip, mut file) = (None, None, None);
    let (mut path, mut base, mut revision) = (None, None, None);
    let mut blame = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        match key {
            "branch" if branch.is_none() => {
                let name = browser_issue::unquote(value.as_bytes(), 192)?;
                if !rv_git::valid_branch(name.as_bytes()) {
                    return None;
                }
                branch = Some(name);
            }
            "expected_tip" if tip.is_none() && rv_git::hex_id(value.as_bytes()) => {
                tip = Some(value)
            }
            "path" if path.is_none() && file.is_none() => {
                let name = browser_issue::unquote(value.as_bytes(), 4094)?;
                if name.is_empty() || !repo_facts::valid_path(&name) {
                    return None;
                }
                path = Some(name);
            }
            "base" if oid.is_none() && base.is_none() && rv_git::hex_id(value.as_bytes()) => {
                base = Some(value);
            }
            "rev" if oid.is_none() && revision.is_none() && rv_git::hex_id(value.as_bytes()) => {
                revision = Some(value);
            }
            "blame"
                if oid.is_none()
                    && blame.is_none()
                    && value.len() <= 4
                    && !value.starts_with('0')
                    && value.bytes().all(|c| c.is_ascii_digit()) =>
            {
                let start = value.parse::<usize>().ok()?;
                if !(1..=history::MAX_BLAME_LINES).contains(&start) {
                    return None;
                }
                blame = Some(start);
            }
            "file"
                if oid.is_some()
                    && file.is_none()
                    && path.is_none()
                    && value.len() <= 3
                    && !value.starts_with('0')
                    && value.bytes().all(|c| c.is_ascii_digit()) =>
            {
                file = Some(value.parse::<usize>().ok()?.checked_sub(1)?);
            }
            _ => return None,
        }
    }
    if (oid.is_none() && path.is_none())
        || ((base.is_some() || blame.is_some()) && revision.is_none())
        || (base.is_some() && blame.is_some())
    {
        return None;
    }
    Some(Request {
        oid,
        branch: branch?,
        tip: tip?,
        file,
        path,
        base,
        revision,
        blame,
        layout: Default::default(),
    })
}

pub(super) fn return_target(oid: Option<&str>, query: &str) -> bool {
    parse(oid, query).is_some_and(|request| request.file.is_none_or(|index| index < 256))
}

pub(super) fn diff_return(oid: Option<&str>, query: &str) -> bool {
    parse(oid, query).is_some_and(|request| {
        request.file.is_none_or(|index| index < 256)
            && (request.oid.is_some() || request.base.is_some())
    })
}

pub(super) fn changes(files: &[rv_git::ChangedFile]) -> Vec<Change<'_>> {
    files
        .iter()
        .map(|f| Change {
            path: &f.path,
            before: f.before,
            after: f.after,
        })
        .collect()
}

pub(super) fn patch(p: &FilePatch) -> Patch<'_> {
    match p {
        FilePatch::Text { before, after } => Patch::Text { before, after },
        FilePatch::Binary => Patch::Binary,
        FilePatch::ModeOnly => Patch::ModeOnly,
        FilePatch::Lfs => Patch::Lfs,
        FilePatch::Limited => Patch::Limited,
    }
}

fn render(
    actor: &repo_facts::Actor,
    slug: &str,
    locale: ui::Locale,
    r: &Request<'_>,
    data: &CommitReport,
) -> Option<String> {
    let visible: Vec<_> = actor
        .visible
        .iter()
        .map(|s| ui::Slug::from_catalog(s))
        .collect::<Option<_>>()?;
    let (mut chrome, repo) =
        git_session::chrome(actor, &visible, slug, &r.branch, locale, ui::RepoTab::Code)?;
    chrome.diff_layout = r.layout;
    let files = changes(&data.files);
    let patch = data.patch.as_ref().map(patch);
    let parent = match &data.parent {
        None => None,
        Some(id) => Some(Oid::from_git(id)?),
    };
    let other_parents = data
        .other_parents
        .iter()
        .map(|(oid, branch)| Some((Oid::from_git(oid)?, branch.as_deref())))
        .collect::<Option<Vec<_>>>()?;
    commit::render(
        chrome,
        Review {
            repo,
            branch: &r.branch,
            tip: Oid::from_git(r.tip)?,
            commit: Commit {
                oid: Oid::from_git(r.oid?)?,
                subject: &data.subject,
            },
            parent,
            parent_visible: data.parent_visible,
            other_parents: &other_parents,
            description: &data.description,
            files: &files,
            selected: match r.path.as_deref() {
                Some(path) => data.files.iter().position(|f| f.path == path)?,
                None => r.file.unwrap_or(0),
            },
            patch,
        },
    )
    .ok()
}

fn snapshot<'a>(
    data: Option<&'a rv_git::FileSnapshot>,
    revision: Option<&str>,
) -> Option<Option<history::Snapshot<'a>>> {
    Some(match (data, revision) {
        (None, None) => None,
        (Some(v), Some(rev)) if v.oid == rev => Some(history::Snapshot {
            oid: Oid::from_git(&v.oid)?,
            mode: v.mode,
            content: match &v.content {
                FileContent::Text(t) => history::Content::Text(t),
                FileContent::Binary => history::Content::Binary,
                FileContent::Lfs => history::Content::Lfs,
                FileContent::Limited => history::Content::Limited,
            },
        }),
        _ => return None,
    })
}

fn render_history(
    actor: &repo_facts::Actor,
    slug: &str,
    locale: ui::Locale,
    r: &Request<'_>,
    data: &FileHistory,
) -> Option<String> {
    let visible: Vec<_> = actor
        .visible
        .iter()
        .map(|s| ui::Slug::from_catalog(s))
        .collect::<Option<_>>()?;
    let (mut chrome, repo) =
        git_session::chrome(actor, &visible, slug, &r.branch, locale, ui::RepoTab::Code)?;
    chrome.diff_layout = r.layout;
    let changes: Vec<_> = data
        .entries
        .iter()
        .map(|e| {
            Some(history::Change {
                commit: Commit {
                    oid: Oid::from_git(&e.oid)?,
                    subject: &e.subject,
                },
                before: e.before,
                after: e.after,
            })
        })
        .collect::<Option<_>>()?;
    let blame = match (r.blame, data.blame.as_deref()) {
        (None, None) => None,
        (None, Some(_)) => return None,
        (Some(start), rows) => {
            let lines = if let Some(rows) = rows {
                let mut lines = Vec::with_capacity(rows.len());
                for row in rows {
                    lines.push(match row {
                        Some(origin) => Some(history::Origin {
                            oid: Oid::from_git(&origin.oid)?,
                            line: origin.line,
                        }),
                        None => None,
                    });
                }
                Some(lines)
            } else {
                None
            };
            Some(history::Blame { start, lines })
        }
    };
    history::render(
        chrome,
        history::History {
            repo,
            branch: &r.branch,
            tip: Oid::from_git(r.tip)?,
            path: r.path.as_deref()?,
            changes: &changes,
            at_tip: data.at_tip,
            limited: data.limited,
            base: snapshot(data.base.as_ref(), r.base)?,
            snapshot: snapshot(data.snapshot.as_ref(), r.revision)?,
            blame,
        },
    )
    .ok()
}

fn read_page(
    repo: &git_session::Repository<'_>,
    slug: &str,
    locale: ui::Locale,
    req: &Request<'_>,
) -> Result<Option<String>, ReadError> {
    match req.oid {
        Some(id) => {
            let report = repo.commit(&req.branch, req.tip, id, req.file, req.path.as_deref())?;
            Ok(render(&repo.actor, slug, locale, req, &report))
        }
        None => {
            let path = req.path.as_deref().ok_or(ReadError::Invalid)?;
            let report = repo.file_history(
                &req.branch,
                req.tip,
                path,
                req.base,
                req.revision,
                req.blame.is_some(),
            )?;
            if (req.revision.is_some() && report.snapshot.is_none())
                || (req.base.is_some() && report.base.is_none())
            {
                return Err(ReadError::Invalid);
            }
            Ok(render_history(&repo.actor, slug, locale, req, &report))
        }
    }
}

pub(super) fn page(
    f: &volume::Fence,
    slug: &str,
    oid: Option<&str>,
    query: &str,
    cookies: &[&str],
) -> Reply {
    let Some(mut req) = parse(oid, query) else {
        return bad_view();
    };
    let digest = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return not_found(),
        None => return bad_head(),
    };
    let repo = match git_session::Repository::open(f, slug, &digest, Duration::from_secs(4)) {
        Ok(v) => v,
        Err(ReadError::Denied) => return not_found(),
        Err(_) => return unavailable(),
    };
    let l = browser_discussion::locale(cookies);
    let locale = if l.ru { ui::Locale::Ru } else { ui::Locale::En };
    req.layout = frontend::diff_layout(cookies);
    let result = match read_page(&repo, slug, locale, &req) {
        Ok(Some(page)) if page.len() <= repo_pages::MAX_CODE_PAGE => (200, page),
        Ok(_) => return unavailable(),
        Err(ReadError::Stale) => answer(
            409,
            l.t(
                "Ветка изменилась. Откройте историю заново.",
                "The branch moved. Reopen its history.",
            ),
        ),
        Err(ReadError::TooLarge) => answer(
            413,
            l.t(
                "Изменения недоступны для предпросмотра. Откройте коммит в локальном клоне.",
                "Changes are outside the preview limits. Open this commit in a local clone.",
            ),
        ),
        Err(ReadError::Invalid | ReadError::Denied) => return not_found(),
        Err(ReadError::Unavailable) => return unavailable(),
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
    use std::fs::File;

    #[test]
    fn only_a_pinned_primary_get_is_admitted() {
        let oid = "1".repeat(40);
        let query = format!("branch=feature%2Fwork&expected_tip={oid}");
        let url = format!("/r/sample/commit/{oid}?{query}");
        assert_eq!(
            owned_fd::lane(&url, "GET"),
            Some((owned_fd::Lane::Nested, Some("sample")))
        );
        assert!(!owned_fd::peer_read(&url, "GET", "sample"));
        for method in ["PUT", "POST", "HEAD"] {
            assert!(owned_fd::lane(&url, method).is_none());
        }
        let r = parse(Some(&oid), &query).unwrap();
        assert_eq!(
            (r.branch.as_str(), r.tip, r.file),
            ("feature/work", oid.as_str(), None)
        );
        assert_eq!(
            parse(Some(&oid), &format!("file=2&{query}")).unwrap().file,
            Some(1)
        );
        for suffix in [
            "&file=0",
            "&file=02",
            "&file=+1",
            "&file=1&file=2",
            "&file=",
            "&path=",
            "&path=src&path=lib",
            "&path=src&file=1",
            "&file=1&path=src",
            "&rev=abc",
            "&path=src%2F..",
            "&branch=main",
            "&expected_tip=0",
            "&&",
        ] {
            assert!(parse(Some(&oid), &format!("{query}{suffix}")).is_none());
        }
        for bad in ["main", "../other", "", "1234"] {
            assert!(parse(Some(bad), &query).is_none());
            assert!(owned_fd::lane(&format!("/r/sample/commit/{bad}?{query}"), "GET").is_none());
        }
        assert!(parse(Some(&oid), "branch=main").is_none());
        assert!(parse(Some(&oid), &format!("expected_tip={oid}")).is_none());
    }

    #[test]
    fn history_needs_a_literal_path_and_a_branch_tip() {
        let oid = "1".repeat(40);
        let url = format!("/r/sample/history?branch=main&path=src%2Ffile+1&expected_tip={oid}");
        assert_eq!(
            owned_fd::lane(&url, "GET"),
            Some((owned_fd::Lane::Nested, Some("sample")))
        );
        assert!(!owned_fd::peer_read(&url, "GET", "sample"));
        for method in ["PUT", "POST", "HEAD"] {
            assert!(owned_fd::lane(&url, method).is_none());
        }
        for path in [
            "/r/sample/history",
            "/r/sample/history/?path=a",
            "/r/sample/history/extra?path=b",
        ] {
            assert!(owned_fd::lane(path, "GET").is_none());
        }
        let query = url.split_once('?').unwrap().1;
        let req = parse(None, query).unwrap();
        assert_eq!(req.path.as_deref(), Some("src/file 1"));
        assert!(req.revision.is_none() && req.base.is_none() && req.blame.is_none());
        let blame = format!("{query}&rev={oid}&blame=4096");
        assert_eq!(parse(None, &blame).unwrap().blame, Some(4096));
        assert!(parse(Some(&oid), &blame).is_none());
        assert!(parse(None, &format!("{query}&blame=1")).is_none());
        assert!(parse(None, &format!("{blame}&base={oid}")).is_none());
        assert!(parse(None, &format!("{blame}&blame=1")).is_none());
        for value in ["", "+1", "1.0", "01", "0", "4097", "١", "%31", "99999"] {
            assert!(parse(None, &format!("{query}&rev={oid}&blame={value}")).is_none());
        }
        let other = "e".repeat(40);
        let pair = format!("{query}&base={other}&rev={oid}");
        let compared = parse(None, &pair).unwrap();
        assert_eq!(compared.base, Some(other.as_str()));
        assert_eq!(compared.revision, Some(oid.as_str()));
        assert!(parse(Some(&oid), &pair).is_none());
        assert!(parse(None, &format!("{query}&base={other}")).is_none());
        assert!(parse(None, &format!("{pair}&base={other}")).is_none());
        assert!(parse(None, &format!("{query}&rev={oid}&base=main")).is_none());
        assert!(parse(None, &format!("{query}&base={oid}&rev={oid}")).is_some());
        assert_eq!(
            parse(None, &format!("{query}&rev={oid}")).unwrap().revision,
            Some(oid.as_str())
        );
        assert!(parse(Some(&oid), &format!("{query}&rev={oid}")).is_none());
        assert!(parse(None, &format!("branch=main&expected_tip={oid}")).is_none());
        assert!(parse(None, "branch=main&path=src").is_none());
        assert!(parse(None, &format!("path=src&expected_tip={oid}")).is_none());
        for suffix in [
            "&file=1",
            "&path=src",
            "&rev=main",
            "&x=1",
            "&branch=topic",
            "&expected_tip=0",
        ] {
            assert!(parse(None, &format!("{query}{suffix}")).is_none());
        }
        assert!(parse(None, &format!("{query}&rev={oid}&rev={oid}")).is_none());
        for invalid in [
            "",
            "..",
            "%2Fsrc",
            "a%2F%2Ffile",
            "%2E%2Ffile",
            "a%00b",
            "a%0Ab",
        ] {
            assert!(
                parse(
                    None,
                    &format!("branch=main&expected_tip={oid}&path={invalid}")
                )
                .is_none()
            );
        }
    }

    #[test]
    fn stock_commit_renders_only_for_a_visible_repository() {
        let Ok(root) = std::env::var("RV_UI_CODE_QA_ROOT") else {
            return;
        };
        let reg =
            std::fs::read(std::path::Path::new(&root).join(".rv-forge-registration")).unwrap();
        let until = Instant::now() + Duration::from_secs(8);
        let open = || File::open(&root).unwrap();
        let branches = rv_git::prepare_read(open(), &reg, rv_git::ReadOp::Branches, &vec![], until)
            .unwrap()
            .finish(open(), &reg, until, || true)
            .unwrap();
        let branches = repo_facts::decode_branches(&branches).unwrap();
        let tip = &branches.iter().find(|(b, _)| b == "main").unwrap().1;
        let query = format!("branch=main&expected_tip={tip}");
        let req = parse(Some(tip), &query).unwrap();
        let data = rv_git::prepare_commit(open(), &reg, "main", tip, tip, None, until)
            .unwrap()
            .finish(open(), &reg, until, || true)
            .unwrap();
        let actor = repo_facts::Actor {
            name: "reader".into(),
            role: ui::Role::Reader,
            csrf: "A".repeat(43),
            access: 1,
            visible: vec!["sample".into()],
        };
        let page = render(&actor, "sample", ui::Locale::Ru, &req, &data).unwrap();
        assert!(
            page.contains("Первый коммит")
                && page.contains("test commit")
                && page.contains("src/деталь.rs")
        );
        assert!(
            page.contains("+проверка &lt;script&gt;")
                && page.contains(&format!("expected_tip={tip}#L1"))
        );
        assert!(!page.contains("<script>") && !page.contains("qa@example.invalid"));
        assert!(render(&actor, "hidden", ui::Locale::Ru, &req, &data).is_none());
        let path = "src/деталь.rs";
        let target = format!("{query}&path=src%2F%D0%B4%D0%B5%D1%82%D0%B0%D0%BB%D1%8C.rs");
        let req = parse(Some(tip), &target).unwrap();
        let data = rv_git::prepare_commit_for_path(open(), &reg, "main", tip, tip, path, until)
            .unwrap()
            .finish(open(), &reg, until, || true)
            .unwrap();
        assert!(
            render(&actor, "sample", ui::Locale::Ru, &req, &data)
                .unwrap()
                .contains("review-history")
        );
        let annotated_query = format!("{target}&rev={tip}&blame=1");
        let annotated = parse(None, &annotated_query).unwrap();
        let data = rv_git::prepare_file_blame(open(), &reg, "main", tip, path, tip, until)
            .unwrap()
            .finish(open(), &reg, until, || true)
            .unwrap();
        let page = render_history(&actor, "sample", ui::Locale::Ru, &annotated, &data).unwrap();
        assert!(page.contains("blame-origin") && page.contains(&format!("rev={tip}#L1")));
        assert!(page.contains("проверка &lt;script&gt;") && !page.contains("qa@example.invalid"));
        assert!(render_history(&actor, "hidden", ui::Locale::Ru, &annotated, &data).is_none());
        let plain_query = format!("{target}&rev={tip}");
        let plain = parse(None, &plain_query).unwrap();
        assert!(render_history(&actor, "sample", ui::Locale::Ru, &plain, &data).is_none());
        let pinned = format!("{target}&base={tip}&rev={tip}");
        let pair = parse(None, &pinned).unwrap();
        let same =
            rv_git::prepare_file_comparison(open(), &reg, "main", tip, path, tip, tip, until)
                .unwrap()
                .finish(open(), &reg, until, || true)
                .unwrap();
        let page = render_history(&actor, "sample", ui::Locale::Ru, &pair, &same).unwrap();
        assert!(page.contains("version-comparison") && !page.contains("review-row"));
        assert!(render_history(&actor, "hidden", ui::Locale::Ru, &pair, &same).is_none());
        let mismatched =
            pinned.replace(&format!("base={tip}"), &format!("base={}", "f".repeat(40)));
        assert!(
            render_history(
                &actor,
                "sample",
                ui::Locale::Ru,
                &parse(None, &mismatched).unwrap(),
                &same
            )
            .is_none()
        );
        for rev in [None, Some(tip.as_str())] {
            let q = if rev.is_some() {
                format!("{target}&rev={tip}")
            } else {
                target.clone()
            };
            let req = parse(None, &q).unwrap();
            let data = rv_git::prepare_file_history(open(), &reg, "main", tip, path, rev, until)
                .unwrap()
                .finish(open(), &reg, until, || true)
                .unwrap();
            let body = render_history(&actor, "sample", ui::Locale::Ru, &req, &data).unwrap();
            assert!(render_history(&actor, "hidden", ui::Locale::Ru, &req, &data).is_none());
            assert!(
                body.contains(path)
                    && !body.contains("<script>")
                    && !body.contains("qa@example.invalid")
            );
            if rev.is_some() {
                assert!(body.contains("проверка &lt;script&gt;") && body.contains("id=\"L1\""));
            } else {
                assert!(
                    body.contains("История файла")
                        && body.contains("test commit")
                        && body.contains(&format!("&amp;rev={tip}"))
                );
            }
        }
    }
}
