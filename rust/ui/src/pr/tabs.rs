// SPDX-License-Identifier: MIT
//! Native PR pages share the same identity and immutable pair. Only the
//! conversation can change PR state. File comments attach to the same pair.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewTab {
    Commits,
    Files,
    Update,
    Incoming,
    /// Compare one branch from the opening pair (0) or a prior revision.
    Range {
        start: u32,
        source: bool,
    },
}

impl ReviewTab {
    pub(super) fn at(self, reviewed: &str) -> String {
        match self {
            Self::Commits => format!("{reviewed}/commits"),
            Self::Files => format!("{reviewed}/files"),
            Self::Update => format!("{reviewed}/updates"),
            Self::Incoming => format!("{reviewed}/incoming"),
            Self::Range { start, source } => {
                let from = if start == 0 {
                    "original".to_owned()
                } else {
                    start.to_string()
                };
                let branch = if source { "source" } else { "target" };
                format!("{reviewed}/since/{from}/{branch}")
            }
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Commits => "compare.commits",
            Self::Files => "pull.changed_files",
            Self::Update => "pull.update_only",
            Self::Incoming => "pull.branch_incoming",
            Self::Range { .. } => "pull.range_title",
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

pub(super) fn navigation(
    l: Locale,
    base: &str,
    p: Pull<'_>,
    active: Option<ReviewTab>,
    versions: Versions<'_>,
) -> String {
    let reviewed = review_url(base, versions.selected);
    let active_tab = match active {
        Some(ReviewTab::Update | ReviewTab::Incoming | ReviewTab::Range { .. }) => {
            Some(ReviewTab::Files)
        }
        tab => tab,
    };
    let mut html = format!(
        r#"<nav class="pr-tabs" aria-label="{}">"#,
        l.tr("pull.review_nav")
    );
    for (tab, symbol) in [
        (None, "comment"),
        (Some(ReviewTab::Commits), "commit"),
        (Some(ReviewTab::Files), "file"),
    ] {
        let href = match tab {
            Some(tab) => tab.at(&reviewed),
            None if p.state == State::Open && versions.selected == Some(versions.latest()) => {
                reviewed.clone()
            }
            None => base.to_owned(),
        };
        let label = l.tr(tab.map_or("pull.review_discussion", ReviewTab::label));
        let current = if tab == active_tab {
            r#" aria-current="page""#
        } else {
            ""
        };
        let _ = write!(html, r#"<a href="{href}"{current}>{}"#, icon(symbol));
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
    html.push_str("</nav>");
    if versions.latest() == 0 {
        return html;
    }
    let menu = history(l, base, p, active, versions);
    format!(r#"<div class="pr-version-nav">{html}{menu}</div>"#)
}

pub(super) fn revision_label(l: Locale, revision: Option<u32>) -> String {
    revision.map_or_else(
        || l.tr("pull.revision_original"),
        |number| l.named("pull.revision_number", "{number}", &number.to_string()),
    )
}

fn history(
    l: Locale,
    base: &str,
    p: Pull<'_>,
    tab: Option<ReviewTab>,
    versions: Versions<'_>,
) -> String {
    let label = revision_label(l, versions.selected);
    let mut html = format!(
        r#"<details class="pr-version-history"><summary title="{}">{} {label} {}</summary><ul aria-label="{}">"#,
        l.tr("pull.revision_history"),
        icon("commit"),
        icon("down"),
        l.tr("pull.revision_history")
    );
    if p.state == State::Closed {
        let _ = write!(
            html,
            r#"<li class="pr-version-note">{}</li>"#,
            l.tr("pull.revision_closed")
        );
    }
    for version in (0..=versions.latest()).rev() {
        let revision = (version > 0).then_some(version);
        let listed = review_url(base, revision);
        let url = match tab {
            Some(ReviewTab::Range { .. }) => ReviewTab::Files.at(&listed),
            Some(ReviewTab::Update) if revision.is_none() => ReviewTab::Files.at(&listed),
            Some(tab) => tab.at(&listed),
            None if p.state == State::Open && version == versions.latest() => listed,
            None => ReviewTab::Files.at(&listed),
        };
        let (current, mark) = if versions.selected == revision {
            (r#" aria-current="true""#, icon("check"))
        } else {
            ("", String::new())
        };
        let _ = write!(
            html,
            r#"<li class="pr-version-item"><a href="{url}"{current}><span>{mark}</span><span>{}</span>"#,
            revision_label(l, revision)
        );
        if let Some(number) = revision {
            let update = versions.updates[(number - 1) as usize];
            let branch = escape(if update.source { p.source } else { p.target });
            let _ = write!(
                html,
                r#"<bdi title="{branch}">{branch}</bdi><code title="{}">{}</code>"#,
                update.tip.as_str(),
                update.tip.short(8)
            );
            let label = match update.kind {
                UpdateKind::Resolution => Some("resolve.ready"),
                UpdateKind::BranchUpdate => Some("pull.branch_updated"),
                UpdateKind::Push => None,
            };
            if let Some(key) = label {
                let _ = write!(html, r#"<small>{}</small>"#, l.tr(key));
            }
        }
        html.push_str("</a>");
        html.push_str(&range::choice(l, base, versions, version));
        html.push_str("</li>");
    }
    html + "</ul></details>"
}

fn scope(
    l: Locale,
    url: &str,
    tab: ReviewTab,
    branch: &str,
    p: Pull<'_>,
    data: &compare::Review<'_>,
) -> String {
    let mut html = String::from(r#"<div class="pr-scope"><div class="pr-scope-links">"#);
    for (view, key) in [
        (ReviewTab::Files, "pull.update_all"),
        (ReviewTab::Update, "pull.update_only"),
    ] {
        let active = if view == tab {
            r#" aria-current="page""#
        } else {
            ""
        };
        let _ = write!(
            html,
            r#"<a href="{}"{active}>{}</a>"#,
            view.at(url),
            l.tr(key)
        );
    }
    html.push_str("</div>");
    if tab == ReviewTab::Update {
        let _ = write!(
            html,
            r#"<div class="pr-pair"><bdi class="compare-name">{}</bdi><code title="{}">{}</code> → <code title="{}">{}</code></div>"#,
            escape(branch),
            data.base.tip.as_str(),
            data.base.tip.short(8),
            data.head.tip.as_str(),
            data.head.tip.short(8)
        );
    } else {
        html.push_str(&pair(l, p, data));
    }
    html + "</div>"
}

fn branch(name: &str, tip: Oid<'_>) -> String {
    format!(
        r#"<span><bdi class="compare-name">{}</bdi> <code title="{}">{}</code></span>"#,
        escape(name),
        tip.as_str(),
        tip.short(8)
    )
}

fn incoming(l: Locale, url: &str, p: Pull<'_>, data: &compare::Review<'_>) -> String {
    format!(
        r#"<div class="pr-scope pr-incoming"><div class="pr-pair"><span>{}</span>{}<span aria-hidden="true">→</span>{}</div>
            <a class="btn" href="{url}">{}</a></div>"#,
        l.tr("pull.branch_incoming"),
        branch(p.target, data.head.tip),
        branch(p.source, data.base.tip),
        l.tr("pull.branch_back")
    )
}

fn pair(l: Locale, p: Pull<'_>, data: &compare::Review<'_>) -> String {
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
    versioned_revisions(c, repo, p, tab, data, Versions::default())
}

/// Render the selected immutable version and its associated inline comments.
pub fn versioned_revisions(
    c: Chrome<'_>,
    repo: RepoChrome<'_>,
    p: Pull<'_>,
    tab: ReviewTab,
    data: Reviewed<'_>,
    versions: Versions<'_>,
) -> Result<String, Denial> {
    let slug = repo.slug;
    if !c.visible_repos.contains(&slug) || repo.features.large || !repo.features.compare {
        return Err(Denial::UnknownRepository);
    }
    let l = c.locale;
    let url = link(slug, p.id);
    let active = versions.active();
    if active.is_none()
        && (versions.selected.is_some()
            || matches!(tab, ReviewTab::Update | ReviewTab::Range { .. }))
    {
        return Err(Denial::UnknownRepository);
    }
    let reviewed = review_url(&url, versions.selected);
    let path = tab.at(&reviewed);
    let mut return_to = path.clone();
    let mut body = heading(l, repo, p) + &navigation(l, &url, p, Some(tab), versions);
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
            let witnessed = |branch: &str| {
                s.head.name == branch || (p.state == State::Merged && s.head.name == p.target)
            };
            let changed = if active.is_some_and(|update| update.source) {
                p.source
            } else {
                p.target
            };
            let valid = if tab == ReviewTab::Update {
                s.base.name == s.head.name
                    && witnessed(changed)
                    && active.is_some_and(|update| update.tip == s.head.tip)
            } else if let ReviewTab::Range { start, source } = tab {
                let branch = if source { p.source } else { p.target };
                s.base.name == s.head.name
                    && witnessed(branch)
                    && s.base.tip != s.head.tip
                    && range::tip(versions, start, source) == Some(s.head.tip)
            } else if tab == ReviewTab::Incoming {
                p.target == s.head.name
                    && (p.source == s.base.name
                        || (p.state == State::Merged && p.target == s.base.name))
            } else {
                p.target == s.base.name && witnessed(p.source)
            };
            if s.mode != compare::Mode::Changes || !valid {
                return Err(Denial::UnknownRepository);
            }
            if matches!(tab, ReviewTab::Files | ReviewTab::Commits)
                && lines.comments.len() == p.comment_count as usize
            {
                let pin = ReviewPin::new(
                    versions.selected.unwrap_or(0),
                    s.head.tip.as_str(),
                    s.base.tip.as_str(),
                );
                if let Some(pin) = pin {
                    let reviews = ReviewSummary::new(p.author, Some(pin), lines.comments);
                    body.push_str(&reviews::bar(
                        c,
                        slug,
                        p,
                        versions,
                        &reviews,
                        pin,
                        reviews::Controls {
                            submit: lines.can_review && lines.can_comment && head_current,
                            ..Default::default()
                        },
                    ));
                }
            }
            if tab == ReviewTab::Incoming {
                let back = if p.state == State::Open
                    && head_current
                    && lines.can_manage
                    && c.session.actor.role != Role::Reader
                    && versions.selected.unwrap_or(0) == versions.latest()
                    && s.ahead > 0
                    && s.behind > 0
                {
                    format!("{reviewed}#pull-update-branch")
                } else {
                    reviewed.clone()
                };
                body.push_str(&incoming(l, &back, p, &s));
            } else if let ReviewTab::Range { start, source } = tab {
                body.push_str(&range::scope(l, &reviewed, versions, p, &s, start, source));
            } else if active.is_some() && tab != ReviewTab::Commits {
                body.push_str(&scope(l, &reviewed, tab, changed, p, &s));
            } else {
                body.push_str(&pair(l, p, &s));
            }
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
                ReviewTab::Files
                | ReviewTab::Update
                | ReviewTab::Incoming
                | ReviewTab::Range { .. } => {
                    if s.files.is_some_and(|files| !files.is_empty()) {
                        let _ = write!(return_to, "?file={}", s.selected + 1);
                    }
                    // Incoming and range diffs use different bases. Line anchors
                    // and comment forms belong only to the full PR comparison.
                    let notes = (tab == ReviewTab::Files)
                        .then(|| Annotations::new(c, slug, p, &s, lines, versions.selected))
                        .transpose()?;
                    if let Some(line) = notes.as_ref().and_then(|n| n.selected) {
                        return_to = format!("{path}?{}", line.query());
                    }
                    body.push_str(&compare::changes(
                        l,
                        slug,
                        &s,
                        &path,
                        head_current,
                        notes.as_ref(),
                        crate::commit::Controls::new(c, &return_to),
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
