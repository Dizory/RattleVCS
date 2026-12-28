// SPDX-License-Identifier: MIT
//! Native PR pages share the same identity and immutable pair. Only the
//! conversation can change PR state. File comments attach to the same pair.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewTab {
    Commits,
    Files,
}

impl ReviewTab {
    fn path(self) -> &'static str {
        match self {
            Self::Commits => "/commits",
            Self::Files => "/files",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Commits => "compare.commits",
            Self::Files => "pull.changed_files",
        }
    }
}

pub enum Reviewed<'a> {
    Available {
        review: compare::Review<'a>,
        head_current: bool,
        lines: ReviewLines<'a>,
    },
    Missing,
    Limited,
}

pub(super) fn nav(l: Locale, slug: Slug<'_>, p: Pull<'_>, active: Option<ReviewTab>) -> String {
    let base = link(slug, p.id);
    let mut html = format!(
        r#"<nav class="pr-tabs" aria-label="{}">"#,
        l.tr("pull.review_nav")
    );
    for (tab, symbol) in [
        (None, "comment"),
        (Some(ReviewTab::Commits), "commit"),
        (Some(ReviewTab::Files), "file"),
    ] {
        let href = tab.map_or("", ReviewTab::path);
        let label = l.tr(tab.map_or("pull.review_discussion", ReviewTab::label));
        let current = if tab == active {
            r#" aria-current="page""#
        } else {
            ""
        };
        let _ = write!(html, r#"<a href="{base}{href}"{current}>{}"#, icon(symbol));
        if tab == Some(ReviewTab::Files) {
            let _ = write!(
                html,
                r#"<span class="pr-full">{label}</span><span class="pr-short">{}</span>"#,
                l.tr("code.files")
            );
        } else {
            html.push_str(&label);
        }
        html.push_str("</a>");
    }
    html + "</nav>"
}

fn pair(l: Locale, p: Pull<'_>, data: &compare::Review<'_>) -> String {
    let branch = |name: &str, tip: Oid<'_>| {
        format!(
            r#"<span><bdi class="compare-name">{}</bdi> <code title="{}">{}</code></span>"#,
            escape(name),
            tip.as_str(),
            tip.short(8)
        )
    };
    format!(
        r#"<div class="pr-pair"><span>{}</span>{}<span aria-hidden="true">←</span>{}</div>"#,
        l.tr("pull.review_pair"),
        branch(p.target, data.base.tip),
        branch(p.source, data.head.tip)
    )
}

/// Render only reviewed data from the PR's stored commit pair. The head
/// witness can be the target itself after a fast-forward.
pub fn revisions(
    c: Chrome<'_>,
    repo: RepoChrome<'_>,
    p: Pull<'_>,
    tab: ReviewTab,
    data: Reviewed<'_>,
) -> Result<String, Denial> {
    let slug = repo.slug;
    if !c.visible_repos.contains(&slug) || repo.features.large || !repo.features.compare {
        return Err(Denial::UnknownRepository);
    }
    let l = c.locale;
    let url = link(slug, p.id);
    let path = url.clone() + tab.path();
    let mut return_to = path.clone();
    let mut body = heading(l, repo, p) + &nav(l, slug, p, Some(tab));
    match data {
        Reviewed::Missing | Reviewed::Limited => {
            let key = if matches!(data, Reviewed::Missing) {
                "pull.review_unavailable"
            } else {
                "pull.review_limit"
            };
            let _ = write!(
                body,
                r#"<div class="pr-merge-alert" role="alert">{} <a href="{url}">{}</a></div>"#,
                l.tr(key),
                l.tr("pull.open")
            );
        }
        Reviewed::Available {
            review: s,
            head_current,
            lines,
        } => {
            if s.mode != compare::Mode::Changes
                || p.target != s.base.name
                || (s.head.name != p.source
                    && !(p.state == State::Merged && s.head.name == p.target))
            {
                return Err(Denial::UnknownRepository);
            }
            body.push_str(&pair(l, p, &s));
            match tab {
                ReviewTab::Commits => {
                    let _ = write!(
                        body,
                        r#"<section class="panel compare-log pr-commits" aria-labelledby="pr-commits-title">
                        <header class="panel-header"><h2 id="pr-commits-title">{}</h2><span class="count">{}</span></header>"#,
                        l.tr("compare.commits"),
                        s.ahead
                    );
                    if s.commits.is_empty() {
                        let _ = write!(
                            body,
                            r#"<p class="review-note">{}</p>"#,
                            l.tr("pull.review_empty")
                        );
                    } else {
                        body.push_str(&compare::commit_rows(l, slug, &s, head_current));
                    }
                    body.push_str("</section>");
                }
                ReviewTab::Files => {
                    if s.files.is_some_and(|files| !files.is_empty()) {
                        let _ = write!(return_to, "?file={}", s.selected + 1);
                    }
                    let notes = Annotations::new(c, slug, p, &s, lines)?;
                    if let Some(line) = notes.selected {
                        return_to = format!("{path}?{}", line.query());
                    }
                    body.push_str(&compare::changes(
                        l,
                        slug,
                        &s,
                        &path,
                        head_current,
                        Some(&notes),
                    )?);
                }
            }
        }
    }
    let title = format!("{} · #{} {}", l.text(tab.label()), p.id, p.title);
    Ok(document(
        l,
        &title,
        &shell_at(
            c,
            Active::Repos,
            Some(RepoChrome {
                active: RepoTab::Pulls,
                detail: true,
                ..repo
            }),
            &body,
            Some(&return_to),
        ),
    ))
}
