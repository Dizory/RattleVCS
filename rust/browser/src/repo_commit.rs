// SPDX-License-Identifier: MIT
//! Authenticated read-only commit details. The branch and tip are mandatory.
use super::*;
use rv_git::{CommitReport, FilePatch, ReadError};
use rv_ui::{
    self as ui,
    code::{Commit, Oid},
    commit::{self, Change, Patch, Review},
};

struct Request<'a> {
    oid: &'a str,
    branch: String,
    tip: &'a str,
    file: Option<usize>,
}

fn parse<'a>(oid: &'a str, query: &'a str) -> Option<Request<'a>> {
    if !rv_git::hex_id(oid.as_bytes()) {
        return None;
    }
    let (mut branch, mut tip, mut file) = (None, None, None);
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
            "file"
                if file.is_none()
                    && value.len() <= 3
                    && !value.starts_with('0')
                    && value.bytes().all(|c| c.is_ascii_digit()) =>
            {
                file = Some(value.parse::<usize>().ok()?.checked_sub(1)?);
            }
            _ => return None,
        }
    }
    Some(Request {
        oid,
        branch: branch?,
        tip: tip?,
        file,
    })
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
    let (chrome, repo) =
        git_session::chrome(actor, &visible, slug, &r.branch, locale, ui::RepoTab::Code)?;
    let files: Vec<_> = data
        .files
        .iter()
        .map(|f| Change {
            path: &f.path,
            before: f.before,
            after: f.after,
        })
        .collect();
    let patch = data.patch.as_ref().map(|p| match p {
        FilePatch::Text { before, after } => Patch::Text { before, after },
        FilePatch::Binary => Patch::Binary,
        FilePatch::ModeOnly => Patch::ModeOnly,
        FilePatch::Lfs => Patch::Lfs,
        FilePatch::Limited => Patch::Limited,
    });
    let parent = match &data.parent {
        None => None,
        Some(id) => Some(Oid::from_git(id)?),
    };
    commit::render(
        chrome,
        Review {
            repo,
            branch: &r.branch,
            tip: Oid::from_git(r.tip)?,
            commit: Commit {
                oid: Oid::from_git(r.oid)?,
                subject: &data.subject,
            },
            parent,
            parent_visible: data.parent_visible,
            merge: data.merge,
            files: &files,
            selected: r.file.unwrap_or(0),
            patch,
        },
    )
    .ok()
}

pub(super) fn page(
    f: &volume::Fence,
    slug: &str,
    oid: &str,
    query: &str,
    cookies: &[&str],
) -> Reply {
    let Some(req) = parse(oid, query) else {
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
    let result = match repo.commit(&req.branch, req.tip, req.oid, req.file) {
        Ok(data) => match render(&repo.actor, slug, locale, &req, &data) {
            Some(page) if page.len() <= repo_pages::MAX_CODE_PAGE => (200, page),
            _ => return unavailable(),
        },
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
        let r = parse(&oid, &query).unwrap();
        assert_eq!(
            (r.branch.as_str(), r.tip, r.file),
            ("feature/work", oid.as_str(), None)
        );
        assert_eq!(
            parse(&oid, &format!("file=2&{query}")).unwrap().file,
            Some(1)
        );
        for suffix in [
            "&file=0",
            "&file=02",
            "&file=+1",
            "&file=1&file=2",
            "&file=",
            "&path=a",
            "&branch=main",
            "&expected_tip=0",
            "&&",
        ] {
            assert!(parse(&oid, &format!("{query}{suffix}")).is_none());
        }
        for bad in ["main", "../other", "", "1234"] {
            assert!(parse(bad, &query).is_none());
            assert!(owned_fd::lane(&format!("/r/sample/commit/{bad}?{query}"), "GET").is_none());
        }
        assert!(parse(&oid, "branch=main").is_none());
        assert!(parse(&oid, &format!("expected_tip={oid}")).is_none());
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
        let req = parse(tip, &query).unwrap();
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
    }
}
