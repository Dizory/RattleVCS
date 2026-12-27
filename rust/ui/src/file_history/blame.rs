// SPDX-License-Identifier: MIT
//! A page of source lines with origins from the same pinned first-parent history.
use super::{Content, History, Oid, Snapshot, url};
use crate::{Locale, code, escape, hidden, icon, source};
use std::fmt::Write as _;

pub const MAX_BLAME_LINES: usize = source::MAX_LINE_LINKS;

#[derive(Clone, Copy)]
pub struct Origin<'a> {
    pub oid: Oid<'a>,
    pub line: usize,
}

pub struct Blame<'a> {
    pub start: usize,
    /// None means unavailable. A missing row origin is older than our window.
    pub lines: Option<Vec<Option<Origin<'a>>>>,
}

fn available(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 128 * 1024
        && text.lines().take(MAX_BLAME_LINES + 1).count() <= MAX_BLAME_LINES
        && !text.lines().any(|line| line.contains('\r'))
        && code::pointer(text).is_none()
}

pub(crate) fn action(l: Locale, base: &str, oid: Oid<'_>, text: &str) -> Option<String> {
    if !available(text) {
        return None;
    }
    let href = format!("{base}&rev={}&blame=", oid.as_str());
    // A link to the first line should leave room for every other page.
    if href.len() + 4 > 4096 {
        return None;
    }
    Some(format!(
        r#"<a class="blame-link" href="{}1" title="{}">{}<span>{}</span></a>"#,
        escape(&href),
        l.tr("history.blame"),
        icon("code"),
        l.tr("history.blame_action")
    ))
}

fn pages(
    l: Locale,
    s: &History<'_>,
    source: &str,
    id: Oid<'_>,
    window: std::ops::RangeInclusive<usize>,
    size: usize,
    total: usize,
) -> String {
    let (start, end) = window.into_inner();
    if start == 1 && end == total {
        return String::new();
    }
    let step = |n: usize, label: &str, glyph: &str| {
        if (1..=total).contains(&n) {
            let title = l.tr(label);
            format!(
                r#"<a class="review-step" href="{}&amp;blame={n}" title="{title}" aria-label="{title}">{glyph}</a>"#,
                escape(source)
            )
        } else {
            format!(r#"<span class="review-step" aria-hidden="true">{glyph}</span>"#)
        }
    };
    let previous = if start == 1 {
        0
    } else {
        start.saturating_sub(size).max(1)
    };
    let mut html = format!(
        r#"<div class="blame-pages"><nav aria-label="{}">{}<span>{start}–{end} / {total}</span>{}</nav>"#,
        l.tr("history.blame"),
        step(previous, "history.blame_previous", "‹"),
        step(end + 1, "history.blame_next", "›")
    );
    // GET form serialization expands '~' to '%7E'.
    if source.replace('~', "%7E").len() + "&blame=4096".len() <= 4096 {
        let label = l.tr("history.blame_jump");
        write!(html,
            r##"<form method="get" action="{}/history" aria-label="{label}">{}{}{}{}<input name="blame" type="number" min="1" max="{total}" required inputmode="numeric" placeholder="{label}" aria-label="{label}"><button class="btn" type="submit" title="{label}" aria-label="{label}">{}</button></form>"##,
            s.repo.slug.url(),
            hidden("branch",s.branch),
            hidden("path",s.path),
            hidden("expected_tip",s.tip.as_str()),
            hidden("rev",id.as_str()),
            icon("arrow")
        ).unwrap();
    }
    html.push_str("</div>");
    html
}

fn rows(
    l: Locale,
    s: &History<'_>,
    source: &str,
    file: &Snapshot<'_>,
    view: &Blame<'_>,
    text: &str,
) -> Option<(String, bool)> {
    let origins = view.lines.as_deref()?;
    if !available(text) || origins.len() != text.lines().count() {
        return None;
    }
    let total = origins.len();
    let start = view.start;
    if start > total {
        return Some((
            format!(
                r#"<p class="review-note">{} <a href="{}&amp;blame=1">{}</a></p>"#,
                l.tr("history.blame_range"),
                escape(source),
                l.tr("history.blame_restart")
            ),
            false,
        ));
    }
    // Leave room for escaped source, commit subjects and long encoded paths.
    let size = (160 * 1024 / (source.len() + 1200)).clamp(1, 100);
    let end = total.min(start + size - 1);
    let mut html = pages(l, s, source, file.oid, start..=end, size, total);
    write!(html,
        r#"<div class="blame-scroll" tabindex="0" role="region" aria-label="{}"><div class="blame-list">"#,
        l.tr("code.file_content")
    ).unwrap();
    let prefix = super::short_prefix(
        s.changes
            .iter()
            .filter(|c| c.after.is_some())
            .map(|c| c.commit.oid),
    );
    let mut previous: Option<Origin<'_>> = None;
    for (i, line) in text.lines().enumerate().take(end).skip(start - 1) {
        let n = i + 1;
        let same = n > start
            && match (previous, origins[i]) {
                (Some(p), Some(v)) => p.oid == v.oid && p.line + 1 == v.line,
                (None, None) => true,
                _ => false,
            };
        let class = if same { " blame-repeat" } else { "" };
        write!(html, r#"<div class="blame-row{class}" id="L{n}">"#).unwrap();
        previous = origins[i];
        if let Some(v) = previous {
            if !(1..=MAX_BLAME_LINES).contains(&v.line) {
                return None;
            }
            let change = s
                .changes
                .iter()
                .find(|c| c.after.is_some() && c.commit.oid == v.oid)?;
            let subject = if change.commit.subject.is_empty() {
                l.tr("code.no_commit_subject")
            } else {
                escape(&change.commit.subject.chars().take(112).collect::<String>())
            };
            let tab = if same { r#" tabindex="-1""# } else { "" };
            write!(html,
                r#"<a class="blame-origin" href="{}#L{}" title="{} · {}"{tab}><code>{}</code><bdi>{subject}</bdi></a>"#,
                s.link(Some(v.oid))?, v.line, l.named("history.at", "{oid}", v.oid.short(12)),
                l.named("search.line","{line}",&v.line.to_string()),v.oid.short(prefix)
            ).unwrap();
        } else {
            write!(
                html,
                r#"<span class="blame-origin earlier">{}</span>"#,
                l.tr("history.blame_earlier")
            )
            .unwrap();
        }
        write!(html,
            r##"<a class="blame-number" href="#L{n}" tabindex="-1" aria-label="{}">{n}</a><code class="blame-text" translate="no">{}</code></div>"##,
            l.named("search.line","{line}",&n.to_string()),source::code_text(line)
        ).unwrap();
    }
    html.push_str("</div></div>");
    if end < total {
        write!(
            html,
            r#"<a class="blame-next" href="{}&amp;blame={}">{}{}</a>"#,
            escape(source),
            end + 1,
            l.tr("history.blame_next"),
            icon("arrow")
        )
        .unwrap();
    }
    write!(
        html,
        r#"<p class="version-limit">{}{}"#,
        icon("info"),
        l.tr("history.blame_help")
    )
    .unwrap();
    if origins.iter().any(Option::is_none) {
        html.push(' ');
        html.push_str(&l.tr("history.blame_boundary"));
    }
    html.push_str("</p>");
    Some((html, true))
}

pub(super) fn render(
    l: Locale,
    s: &History<'_>,
    file: &Snapshot<'_>,
    view: &Blame<'_>,
) -> Option<String> {
    let source = url(s.repo.slug, s.branch, s.tip, s.path, Some(file.oid))?;
    if !(1..=MAX_BLAME_LINES).contains(&view.start) || source.len() + "&blame=4096".len() > 4096 {
        return None;
    }
    let note = |key| {
        (
            format!(r#"<p class="review-note">{}</p>"#, l.tr(key)),
            false,
        )
    };
    let (content, wrap) = match file.content {
        Content::Binary => note("code.binary"),
        Content::Lfs => note("commit.lfs"),
        Content::Text("") => note("code.file_empty"),
        Content::Text(text) => rows(l, s, &source, file, view, text)
            .unwrap_or_else(|| note("history.blame_unavailable")),
        Content::Limited => note("history.blame_unavailable"),
    };
    let label = l.named("history.at", "{oid}", file.oid.short(12));
    let control = if wrap {
        format!(
            r#"<label><input id="blame-wrap" type="checkbox"> {}</label>"#,
            l.tr("commit.wrap")
        )
    } else {
        String::new()
    };
    Some(format!(
        r#"<section class="panel versions blame-panel" aria-labelledby="blame-title"><header class="panel-header"><h2 id="blame-title">{}{}</h2><a class="blame-source" href="{}" aria-label="{label}" title="{label}">{}<code>{}</code></a>{control}</header>{content}</section>"#,
        icon("code"),
        l.tr("history.blame"),
        escape(&source),
        icon("file"),
        file.oid.short(12)
    ))
}
