// SPDX-License-Identifier: MIT
//! A literal path on a pinned branch. Past versions always carry both IDs.
use crate::{
    Active, Chrome, Denial, Locale, RepoChrome, RepoTab, Slug,
    code::{self, Commit, Oid},
    commit, document, escape, form_pct, icon, shell_at, source,
};
use std::fmt::Write as _;

mod blame;
mod comparison;

pub(super) use blame::action as blame_action;
pub use blame::{Blame, MAX_BLAME_LINES, Origin};

pub struct Change<'a> {
    pub commit: Commit<'a>,
    pub before: Option<u32>,
    pub after: Option<u32>,
}

pub enum Content<'a> {
    Text(&'a str),
    Binary,
    Lfs,
    Limited,
}

pub struct Snapshot<'a> {
    pub oid: Oid<'a>,
    pub mode: u32,
    pub content: Content<'a>,
}

pub struct History<'a> {
    pub repo: RepoChrome<'a>,
    pub branch: &'a str,
    pub tip: Oid<'a>,
    pub path: &'a str,
    pub changes: &'a [Change<'a>],
    pub at_tip: bool,
    pub limited: bool,
    pub base: Option<Snapshot<'a>>,
    pub snapshot: Option<Snapshot<'a>>,
    pub blame: Option<Blame<'a>>,
}

// Keep generated navigation within the browser's request-target limit.
pub(super) fn url(
    slug: Slug<'_>,
    branch: &str,
    tip: Oid<'_>,
    path: &str,
    revision: Option<Oid<'_>>,
) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    let mut href = format!(
        "{}/history?branch={}&path={}&expected_tip={}",
        slug.url(),
        form_pct(branch),
        form_pct(path),
        tip.as_str()
    );
    if let Some(oid) = revision {
        write!(href, "&rev={}", oid.as_str()).unwrap();
    }
    (href.len() <= 4096).then_some(href)
}

// Keep visible labels distinct. The corresponding links always use full IDs.
fn short_prefix<'a>(ids: impl Iterator<Item = Oid<'a>> + Clone) -> usize {
    (7..40)
        .find(|&n| {
            let mut seen = std::collections::BTreeSet::new();
            ids.clone().all(|id| seen.insert(id.short(n)))
        })
        .unwrap_or(40)
}

impl History<'_> {
    fn link(&self, revision: Option<Oid<'_>>) -> Option<String> {
        url(self.repo.slug, self.branch, self.tip, self.path, revision).map(|p| escape(&p))
    }

    fn diff(&self, id: Oid<'_>) -> String {
        let base = commit::url(self.repo.slug, self.branch, self.tip, id);
        let target = format!("{base}&path={}", form_pct(self.path));
        if target.len() <= 4096 {
            return format!("{}#patch", escape(&target));
        }
        // An exceptionally long path may only fit the history URL.
        escape(&base)
    }

    fn back(&self, l: Locale) -> String {
        let (href, label) = match self.snapshot.as_ref().and_then(|_| self.link(None)) {
            Some(url) => (url, "history.file"),
            None => (
                escape(&code::repo_url(self.repo.slug, self.branch, "")),
                "repo.code",
            ),
        };
        format!(
            r#"<a class="review-back" href="{href}">{} {} <code>{}</code></a>"#,
            icon("branch"),
            l.tr(label),
            escape(self.branch)
        )
    }
}

fn timeline(l: Locale, s: &History<'_>) -> String {
    let mut body = format!(
        r#"<section class="panel versions" aria-labelledby="versions-title"><header class="panel-header"><h2 id="versions-title">{} {}</h2><span class="count">{}</span>"#,
        icon("commit"),
        l.tr("history.file"),
        s.changes.len()
    );
    if s.at_tip {
        let current = format!(
            "{}&expected_tip={}",
            code::repo_url(s.repo.slug, s.branch, s.path),
            s.tip.as_str()
        );
        if current.len() <= 4096 {
            write!(
                body,
                r#"<a class="version-current" href="{}" title="{2}">{1}<span>{2}</span></a>"#,
                escape(&current),
                icon("file"),
                l.tr("history.current")
            )
            .unwrap();
        }
    }
    body.push_str("</header>");
    body.push_str(&comparison::picker(l, s));
    if s.changes.is_empty() {
        write!(
            body,
            r#"<p class="review-note">{}</p>"#,
            l.tr("history.empty")
        )
        .unwrap();
    } else {
        body.push_str(r#"<ol class="version-list">"#);
        for change in s.changes {
            let id = change.commit.oid;
            let subject = if change.commit.subject.is_empty() {
                l.tr("code.no_commit_subject")
            } else {
                escape(change.commit.subject)
            };
            let (kind, key) = match (change.before, change.after) {
                (None, Some(_)) => ("A", "commit.added"),
                (Some(_), None) => ("D", "commit.deleted"),
                _ => ("M", "commit.modified"),
            };
            write!(body,r#"<li><span class="version-mark review-{kind}" aria-hidden="true">{}</span><div class="version-text"><a class="version-change" href="{}"><bdi>{subject}</bdi></a><div class="version-meta"><span class="review-{kind}">{}</span><code translate="no" title="{}">{}</code>"#,
                icon("commit"),s.diff(id),l.tr(key),id.as_str(),id.short(12)).unwrap();
            if let (Some(a), Some(b)) = (change.before, change.after) {
                if a != b {
                    write!(body, "<code>{a:o} → {b:o}</code>").unwrap();
                }
            }
            body.push_str("</div></div>");
            if let Some(href) = change.after.and_then(|_| s.link(Some(id))) {
                let aria = l.named("history.at", "{oid}", id.short(12));
                write!(body,r#"<a class="version-open" href="{href}" aria-label="{aria}" title="{aria}">{} <span>{}</span></a>"#,icon("file"),l.tr("history.open")).unwrap();
            }
            body.push_str("</li>");
        }
        body.push_str("</ol>");
    }
    if s.limited || !s.changes.is_empty() {
        write!(
            body,
            r#"<p class="version-limit">{} {}</p>"#,
            icon("info"),
            l.tr(if s.limited {
                "history.limit"
            } else {
                "code.first_parent"
            })
        )
        .unwrap();
    }
    body.push_str("</section>");
    body
}

fn snapshot(l: Locale, s: &History<'_>, file: &Snapshot<'_>) -> String {
    let mut body = String::from(
        r#"<section class="panel version-source" aria-labelledby="snapshot-title"><header class="panel-header">"#,
    );
    let at = s.changes.iter().position(|v| v.commit.oid == file.oid);
    let commit = escape(&commit::url(s.repo.slug, s.branch, s.tip, file.oid));
    let target = if at.is_some() {
        s.diff(file.oid)
    } else {
        commit
    };
    write!(
        body,
        r#"<h2 id="snapshot-title">{} <a href="{target}"><code title="{}">{}</code></a></h2>"#,
        l.tr("history.version"),
        file.oid.as_str(),
        file.oid.short(12)
    )
    .unwrap();
    if file.mode == 0o100755 {
        body.push_str("<code>100755</code>");
    }
    let preview = match file.content {
        Content::Text(text) if text.len() <= 128 * 1024 => Some(text),
        _ => None,
    };
    if let Some(text) = preview {
        write!(
            body,
            r#"<span class="wb-file-kind">{}</span>"#,
            source::stats(l, text)
        )
        .unwrap();
    }
    if let Some(i) = at {
        let newer = s.changes[..i].iter().rev().find(|v| v.after.is_some());
        let older = s.changes[i + 1..].iter().find(|v| v.after.is_some());
        if newer.is_some() || older.is_some() {
            write!(
                body,
                r#"<nav class="version-pager" aria-label="{}">"#,
                l.tr("history.versions")
            )
            .unwrap();
            for (candidate, key, glyph) in
                [(older, "history.older", "‹"), (newer, "history.newer", "›")]
            {
                if let Some(href) = candidate.and_then(|c| s.link(Some(c.commit.oid))) {
                    let label = l.tr(key);
                    write!(body,r#"<a class="review-step" href="{href}" title="{label}" aria-label="{label}">{glyph}</a>"#).unwrap();
                } else {
                    write!(
                        body,
                        r#"<span class="review-step" aria-hidden="true">{glyph}</span>"#
                    )
                    .unwrap();
                }
            }
            body.push_str("</nav>");
        }
    }
    body.push_str("</header>");
    let action = preview
        .and_then(|text| {
            let base = url(s.repo.slug, s.branch, s.tip, s.path, None)?;
            blame::action(l, &base, file.oid, text)
        })
        .unwrap_or_default();
    if let Some(i) = at {
        let subject = s.changes[i].commit.subject;
        let previous = s.changes[i + 1..]
            .iter()
            .find(|c| c.after.is_some())
            .and_then(|older| comparison::link(s, older.commit.oid, file.oid));
        if !subject.is_empty() || previous.is_some() || !action.is_empty() {
            write!(
                body,
                r#"<div class="version-caption"><bdi>{}</bdi>{action}<a href="{target}">{}</a>"#,
                escape(subject),
                l.tr("commit.patch")
            )
            .unwrap();
            if let Some(href) = previous {
                write!(
                    body,
                    r#"<a class="version-previous" href="{href}">{}</a>"#,
                    l.tr("history.previous_diff")
                )
                .unwrap();
            }
            body.push_str("</div>");
        }
    } else if !action.is_empty() {
        write!(body, r#"<div class="version-caption">{action}</div>"#).unwrap();
    }
    match preview {
        Some(text) => body.push_str(&source::numbered(l, text)),
        None => {
            let key = match file.content {
                Content::Binary => "code.binary",
                Content::Lfs => "commit.lfs",
                _ => "code.file_oversized",
            };
            write!(body, r#"<p class="review-note">{}</p>"#, l.tr(key)).unwrap();
        }
    }
    body.push_str("</section>");
    body
}

pub fn render(c: Chrome<'_>, s: History<'_>) -> Result<String, Denial> {
    if !c.visible_repos.contains(&s.repo.slug) || s.path.is_empty() {
        return Err(Denial::UnknownRepository);
    }
    let l = c.locale;
    let title = l.text(if s.blame.is_some() {
        "history.blame"
    } else if s.base.is_some() {
        "history.comparison"
    } else if s.snapshot.is_some() {
        "history.version"
    } else {
        "history.file"
    });
    let mut body = format!(
        r#"<header class="review-heading version-heading">{}<h1><bdi translate="no">{}</bdi></h1></header>"#,
        s.back(l),
        escape(s.path)
    );
    let mut return_to = url(
        s.repo.slug,
        s.branch,
        s.tip,
        s.path,
        s.snapshot.as_ref().map(|file| file.oid),
    );
    match (&s.base, &s.snapshot, &s.blame) {
        (None, Some(file), Some(view)) => {
            if let Some(path) = &mut return_to {
                let _ = write!(path, "&blame={}", view.start);
            }
            body.push_str(&blame::render(l, &s, file, view).ok_or(Denial::UnknownRepository)?)
        }
        (Some(old), Some(new), None) => {
            let path = comparison::target(&s, old.oid, new.oid).ok_or(Denial::UnknownRepository)?;
            let controls = crate::commit::Controls::new(c, &path);
            body.push_str(
                &comparison::render(l, &s, old, new, controls).ok_or(Denial::UnknownRepository)?,
            );
            return_to = Some(path);
        }
        (None, Some(file), None) => body.push_str(&snapshot(l, &s, file)),
        (None, None, None) => body.push_str(&timeline(l, &s)),
        _ => return Err(Denial::UnknownRepository),
    }
    let repo = RepoChrome {
        active: RepoTab::Code,
        detail: true,
        branch: Some(s.branch),
        ..s.repo
    };
    Ok(document(
        l,
        &format!("{} · {}", title, s.path),
        &shell_at(
            c,
            Active::Repos,
            Some(repo),
            &body,
            return_to.as_deref().filter(|path| commit::can_return(path)),
        ),
    ))
}
