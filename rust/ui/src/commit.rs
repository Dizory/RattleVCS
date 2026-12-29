// SPDX-License-Identifier: MIT
//! A pinned first-parent comparison. Only the selected patch is rendered.
use crate::{
    code::{self, Oid},
    *,
};
mod alignment;
#[path = "../../line_diff.rs"]
mod line_diff;
mod rows;
#[cfg(test)]
mod tests;
mod threads;

/// Browser preference only. Git objects and review permalinks never depend on it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Layout {
    #[default]
    Unified,
    Split,
}

// The edge limits the entire request line, including method, spaces and CRLF.
pub const MAX_RETURN_TO: usize = 4096 - b"GET  HTTP/1.1\r\n".len();
pub const MAX_PREFERENCE_FORM: usize = 8192;

pub(super) fn can_return(path: &str) -> bool {
    // The browser URL-encodes the already escaped target a second time.
    // A long literal path made of spaces or tildes can triple in size.
    let encoded = path
        .bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b'*' => 1,
            _ => 3,
        })
        .sum::<usize>();
    path.len() <= MAX_RETURN_TO
        && encoded + "csrf=&return_to=&view=unified".len() + 43 <= MAX_PREFERENCE_FORM
}

pub struct Change<'a> {
    pub path: &'a str,
    pub before: Option<u32>,
    pub after: Option<u32>,
}

#[derive(Clone, Copy)]
pub enum Patch<'a> {
    Text { before: &'a str, after: &'a str },
    Binary,
    Lfs,
    Limited,
    ModeOnly,
}

pub struct Review<'a> {
    pub repo: RepoChrome<'a>,
    pub branch: &'a str,
    pub tip: Oid<'a>,
    pub commit: code::Commit<'a>,
    pub parent: Option<Oid<'a>>,
    pub parent_visible: bool,
    pub other_parents: &'a [(Oid<'a>, Option<&'a str>)],
    pub description: &'a str,
    pub files: &'a [Change<'a>],
    pub selected: usize,
    pub patch: Option<Patch<'a>>,
}

pub(super) fn url(slug: Slug<'_>, branch: &str, tip: Oid<'_>, id: Oid<'_>) -> String {
    format!(
        "{}/commit/{}?branch={}&expected_tip={}",
        slug.url(),
        id.as_str(),
        form_pct(branch),
        tip.as_str()
    )
}

fn heading(locale: Locale, s: &Review<'_>) -> String {
    let title = if s.commit.subject.is_empty() {
        locale.text("code.no_commit_subject")
    } else {
        s.commit.subject
    };
    let history = escape(&code::repo_url(s.repo.slug, s.branch, ""));
    let description = if s.description.is_empty() {
        String::new()
    } else {
        format!(
            r#"<p class="review-description" dir="auto">{}</p>"#,
            escape(s.description)
        )
    };
    let mut out = format!(
        r#"<header class="review-heading">
        <a class="review-back" href="{history}#commits-title">{} {} <code>{}</code></a>
        <h1>{}</h1>{description}<div class="review-meta"><span>{} <code class="review-id" translate="no">{}</code></span>"#,
        icon("commit"),
        locale.tr("wb.branch_history"),
        escape(s.branch),
        escape(title),
        locale.tr("commit.heading"),
        s.commit.oid.as_str()
    );
    if let Some(parent) = s.parent {
        let label = locale.tr(if !s.other_parents.is_empty() {
            "commit.first"
        } else {
            "commit.parent"
        });
        let hash = format!(
            r#"<code title="{}">{}</code>"#,
            parent.as_str(),
            parent.short(12)
        );
        let link = if s.parent_visible {
            let path = escape(&url(s.repo.slug, s.branch, s.tip, parent));
            format!(r#"<a href="{path}">{hash}</a>"#)
        } else {
            hash
        };
        let _ = write!(out, r#"<span>{label} {link}</span>"#);
    } else {
        let _ = write!(out, "<span>{}</span>", locale.tr("commit.root"));
    }
    for (index, &(id, branch)) in s.other_parents.iter().enumerate() {
        let label = if index == 0 {
            locale.tr("commit.second").to_owned()
        } else {
            format!("{} {}", locale.tr("commit.parent"), index + 2)
        };
        let hash = format!(r#"<code title="{}">{}</code>"#, id.as_str(), id.short(12));
        let link = match branch {
            Some(name) => {
                let path = escape(&url(s.repo.slug, name, id, id));
                format!(r#"<a href="{path}">{hash}</a>"#)
            }
            None => hash,
        };
        let _ = write!(out, r#"<span>{label} {link}</span>"#);
    }
    out.push_str("</div></header>");
    out
}

#[derive(Clone, Copy)]
pub(super) struct Controls<'a> {
    pub(super) layout: Layout,
    token: Csrf<'a>,
    return_to: &'a str,
}

impl<'a> Controls<'a> {
    pub(super) fn new(c: Chrome<'a>, return_to: &'a str) -> Self {
        Self {
            layout: c.diff_layout,
            token: c.session.csrf,
            return_to,
        }
    }
}

pub(super) struct Files<'a> {
    pub slug: Slug<'a>,
    pub branch: &'a str,
    pub tip: Oid<'a>,
    pub revision: Oid<'a>,
    pub files: &'a [Change<'a>],
    pub selected: usize,
    pub patch: Option<Patch<'a>>,
    /// False for an archived PR whose head is no longer the branch tip.
    pub source_links: bool,
    pub controls: Controls<'a>,
    pub annotations: Option<&'a pr::Annotations>,
}

pub(super) fn file_link(base: &str, index: usize) -> String {
    let separator = if base.contains('?') { "&amp;" } else { "?" };
    format!("{base}{separator}file={}#patch", index + 1)
}

fn file_list(l: Locale, s: &Files<'_>, base: &str) -> String {
    let total = s.files.len();
    let progress = if let Some(notes) = s.annotations {
        let count = (0..total).filter(|&i| notes.viewed(i)).count();
        let label = l.tr("commit.viewed_count");
        format!(
            r#"<span class="count" title="{label}">{count} / {total}</span></header><progress class="review-progress" max="{total}" value="{count}" aria-label="{label}"></progress>"#
        )
    } else {
        format!(r#"<span class="count">{total}</span></header>"#)
    };
    let mut out = format!(
        r#"<nav class="panel review-files" id="review-files" aria-labelledby="review-files-title">
        <header class="panel-header"><h2 id="review-files-title">{}</h2>{progress}
        <ul>"#,
        l.tr("commit.changes")
    );
    for (i, file) in s.files.iter().enumerate() {
        let (status, key) = match (file.before, file.after) {
            (None, _) => ("A", "commit.added"),
            (_, None) => ("D", "commit.deleted"),
            _ => ("M", "commit.modified"),
        };
        let current = if i == s.selected {
            r#" aria-current="page""#
        } else {
            ""
        };
        let mut comments = String::new();
        if s.annotations.is_some_and(|notes| notes.viewed(i)) {
            let label = l.tr("commit.viewed");
            let _ = write!(
                comments,
                r#"<span class="review-done" role="img" aria-label="{label}" title="{label}">{}</span>"#,
                icon("check")
            );
        }
        if let Some(count) = s.annotations.and_then(|a| a.by_file.get(&(i + 1))) {
            let _ = write!(
                comments,
                r#"<span class="pr-file-notes" title="{}">{}{count}</span>"#,
                l.tr("pull.comments"),
                icon("comment")
            );
        }
        let _ = write!(
            out,
            r##"<li><a href="{}"{current}>
            <span class="review-kind review-{status}" title="{label}" aria-hidden="true">{status}</span>
            <span class="sr-only">{label}</span><bdi translate="no">{}</bdi>{comments}</a></li>"##,
            file_link(base, i),
            escape(file.path),
            label = l.tr(key)
        );
    }
    out.push_str("</ul></nav>");
    out
}

fn viewed_controls(l: Locale, s: &Files<'_>, base: &str, out: &mut String) {
    let Some(notes) = s.annotations else { return };
    let viewed = notes.viewed(s.selected);
    let _ = write!(
        out,
        r#"<div class="review-file-actions"><form class="review-viewed" method="post" action="/reviewed-file">{}{}<button type="submit" name="viewed" value="{}" aria-pressed="{viewed}" title="{}">{}{}</button></form>"#,
        csrf(s.controls.token),
        hidden("return_to", s.controls.return_to),
        u8::from(!viewed),
        l.tr(if viewed {
            "commit.unview"
        } else {
            "commit.viewed_hint"
        }),
        icon("check"),
        l.tr("commit.viewed")
    );
    if let Some(next) = (1..s.files.len())
        .map(|step| (s.selected + step) % s.files.len())
        .find(|&index| !notes.viewed(index))
    {
        let label = l.tr("commit.next_unviewed");
        let _ = write!(
            out,
            r#"<a class="review-next-file" href="{}" title="{label}" aria-label="{label}">{}</a>"#,
            file_link(base, next),
            icon("next-file")
        );
    }
    out.push_str("</div>");
}

pub(super) struct Preview {
    layout: Layout,
    html: String,
    counts: Option<(usize, usize)>,
    first_added: Option<usize>,
    limited: bool,
    pub(crate) line_end: Option<usize>,
    threaded_lines: std::collections::BTreeSet<pr::Line>,
}

impl Preview {
    pub(super) fn counts(&self, out: &mut String) {
        if let Some((adds, deletes)) = self.counts {
            let _ = write!(
                out,
                r#"<span class="review-counts"><b class="review-A">+{adds}</b> <b class="review-D">−{deletes}</b></span>"#
            );
        }
    }

    pub(super) fn controls(&self, l: Locale, choice: Controls<'_>, out: &mut String) {
        if self.counts.is_none() || self.html.is_empty() {
            return;
        }
        if can_return(choice.return_to) {
            let _ = write!(
                out,
                r#"<form class="review-layout-switch" method="post" action="/diff-view" aria-label="{}">{}{}"#,
                l.tr("commit.layout"),
                csrf(choice.token),
                hidden("return_to", choice.return_to)
            );
            for (mode, value, key) in [
                (Layout::Unified, "unified", "commit.unified"),
                (Layout::Split, "split", "commit.split"),
            ] {
                let active = mode == choice.layout;
                let _ = write!(
                    out,
                    r#"<button type="submit" name="view" value="{value}" aria-pressed="{active}">{}{}</button>"#,
                    icon(value),
                    l.tr(key)
                );
            }
            out.push_str("</form>");
        }
        let checked = if self.layout == Layout::Split {
            " checked"
        } else {
            ""
        };
        let _ = write!(
            out,
            r#"<label><input id="review-wrap" type="checkbox"{checked}> {}</label>"#,
            l.tr("commit.wrap")
        );
        if choice.layout == Layout::Split && self.layout == Layout::Unified {
            let _ = write!(
                out,
                r#"<span class="review-fallback">{}</span>"#,
                l.tr("commit.split_limit")
            );
        }
    }

    pub(super) fn body(&self, l: Locale, label: &str, out: &mut String) {
        if self.counts.is_some() {
            let split = if self.layout == Layout::Split {
                " review-split"
            } else {
                ""
            };
            let _ = write!(
                out,
                r#"<div class="review-scroll" role="region" aria-label="{}" tabindex="0"><div class="review-code{split}">{}</div></div>"#,
                l.tr(label),
                self.html
            );
        } else {
            out.push_str(&self.html);
        }
        if self.limited {
            let _ = write!(
                out,
                r#"<p class="review-note">{}</p>"#,
                l.tr("commit.limited")
            );
        }
    }

    pub(super) fn message(locale: Locale, key: &str) -> Self {
        Self {
            layout: Layout::Unified,
            html: format!(r#"<p class="review-note">{}</p>"#, locale.tr(key)),
            counts: None,
            first_added: None,
            limited: false,
            line_end: None,
            threaded_lines: Default::default(),
        }
    }

    pub(crate) fn annotated(
        l: Locale,
        before: &str,
        after: &str,
        notes: &pr::Annotations,
        file: usize,
    ) -> Self {
        // Rechecking a submitted comment needs only the canonical set of rows.
        Self::preview(l, before, after, None, Some((notes, file)), None)
    }
}

fn patch(
    l: Locale,
    s: &Files<'_>,
    file: &Change<'_>,
    content: Patch<'_>,
    base: &str,
) -> Result<String, Denial> {
    let mut view = match content {
        Patch::Text { before, after } => Preview::preview(
            l,
            before,
            after,
            None,
            s.annotations.map(|notes| (notes, s.selected + 1)),
            Some(s.controls.layout),
        ),
        Patch::Binary => Preview::message(l, "commit.binary"),
        Patch::Lfs => Preview::message(l, "commit.lfs"),
        Patch::Limited => Preview::message(l, "commit.limited"),
        Patch::ModeOnly => Preview::message(l, "commit.mode"),
    };
    let threads = s
        .annotations
        .map(|notes| threads::Navigation::new(s.files, s.selected, &view.threaded_lines, notes));
    if let Some(notes) = s.annotations.filter(|notes| notes.selected.is_some()) {
        let end = view.line_end.ok_or(Denial::UnknownRepository)?;
        let mut next = String::new();
        if let Some(threads) = &threads {
            threads.render_next(l, &mut next);
        }
        let header_end = notes.thread_header_end;
        if header_end > 0 && !next.is_empty() {
            let (header, rest) = notes.thread.split_at(header_end);
            view.html.insert_str(end, &format!("{header}{next}{rest}"));
        } else {
            view.html.insert_str(end, &notes.thread);
        }
    }
    let toggle = l.tr("commit.files_toggle");
    let mut out = format!(
        r#"<section id="patch" class="panel review-patch" aria-labelledby="patch-title">
        <header class="panel-header"><label class="review-files-toggle" title="{toggle}"><input type="checkbox" id="review-files-visible" aria-label="{toggle}" aria-controls="review-files" checked>{}</label><h2 id="patch-title"><bdi translate="no">{}</bdi></h2>"#,
        icon("file-list"),
        escape(file.path)
    );
    view.counts(&mut out);
    viewed_controls(l, s, base, &mut out);
    out.push_str("</header><div class=\"review-tools\">");
    if s.files.len() > 1 {
        out.push_str(r#"<span class="review-pager">"#);
        for (offset, icon_name, key) in [(-1, "‹", "commit.previous"), (1, "›", "commit.next")]
        {
            if offset == 1 {
                let _ = write!(out, "<span>{} / {}</span>", s.selected + 1, s.files.len());
            }
            let Some(next) = s
                .selected
                .checked_add_signed(offset)
                .filter(|&n| n < s.files.len())
            else {
                let _ = write!(
                    out,
                    r#"<span class="review-step" aria-hidden="true">{icon_name}</span>"#
                );
                continue;
            };
            let label = l.tr(key);
            let _ = write!(
                out,
                r#"<a class="review-step" href="{}" title="{label}" aria-label="{label}">{icon_name}</a>"#,
                file_link(base, next)
            );
        }
        out.push_str("</span>");
    }
    if let (Some(a), Some(b)) = (file.before, file.after) {
        if a != b {
            let _ = write!(out, r#"<code>{a:o} → {b:o}</code>"#);
        }
    }
    if view.counts.is_some()
        && s.annotations
            .is_some_and(|notes| notes.can_comment && notes.selected.is_none())
    {
        let _ = write!(
            out,
            r#"<span class="pr-line-hint">{}</span>"#,
            l.tr("pull.line_hint")
        );
    }
    view.controls(l, s.controls, &mut out);
    if s.source_links {
        let mut links = String::new();
        source_links(l, s, file, &view, &mut links);
        if !links.is_empty() {
            let _ = write!(out, r#"<span class="review-source-links">{links}</span>"#);
        }
    }
    out.push_str("</div>");
    if let Some(threads) = threads {
        threads.render(l, &mut out);
    }
    view.body(l, "commit.patch", &mut out);
    out.push_str("</section>");
    Ok(out)
}

fn source_links(l: Locale, s: &Files<'_>, file: &Change<'_>, view: &Preview, out: &mut String) {
    if let Some(href) = file_history::url(s.slug, s.branch, s.tip, file.path, None) {
        let _ = write!(
            out,
            r#"<a class="review-history" href="{}">{} {}</a>"#,
            escape(&href),
            icon("commit"),
            l.tr("history.file")
        );
    }
    let target = if s.revision == s.tip {
        Some(format!(
            "{}&expected_tip={}",
            code::repo_url(s.slug, s.branch, file.path),
            s.tip.as_str()
        ))
    } else {
        file_history::url(s.slug, s.branch, s.tip, file.path, Some(s.revision))
    };
    if let Some(mut path) = target.filter(|_| file.after.is_some()) {
        if let Some(line) = view.first_added.filter(|&n| n <= 4096) {
            let _ = write!(path, "#L{line}");
        }
        if path.len() <= 4096 {
            let _ = write!(
                out,
                r#"<a class="review-open" href="{}">{}</a>"#,
                escape(&path),
                l.tr("commit.file")
            );
        }
    }
}

/// The caller constructs and escapes the pinned query, without a file number.
pub(super) fn files(l: Locale, s: Files<'_>, base: &str) -> Result<String, Denial> {
    let mut body = String::new();
    match (s.files.get(s.selected), s.patch) {
        (Some(file), Some(content)) => {
            body.push_str(r#"<div class="review-layout">"#);
            body.push_str(&file_list(l, &s, base));
            body.push_str(&patch(l, &s, file, content, base)?);
            body.push_str("</div>");
        }
        (None, None) if s.files.is_empty() && s.selected == 0 => {
            let _ = write!(
                body,
                r#"<p class="panel review-note">{}</p>"#,
                l.tr("commit.empty")
            );
        }
        _ => return Err(Denial::UnknownRepository),
    }
    Ok(body)
}

pub fn render(c: Chrome<'_>, s: Review<'_>) -> Result<String, Denial> {
    if !c.visible_repos.contains(&s.repo.slug) {
        return Err(Denial::UnknownRepository);
    }
    let l = c.locale;
    let canonical = url(s.repo.slug, s.branch, s.tip, s.commit.oid);
    let mut return_to = canonical.clone();
    if !s.files.is_empty() {
        let _ = write!(return_to, "&file={}", s.selected + 1);
    }
    let base = escape(&canonical);
    let mut body = heading(l, &s);
    body.push_str(&files(
        l,
        Files {
            slug: s.repo.slug,
            branch: s.branch,
            tip: s.tip,
            revision: s.commit.oid,
            source_links: true,
            annotations: None,
            controls: Controls::new(c, &return_to),
            files: s.files,
            selected: s.selected,
            patch: s.patch,
        },
        &base,
    )?);
    let repo = RepoChrome {
        active: RepoTab::Code,
        detail: true,
        branch: Some(s.branch),
        ..s.repo
    };
    Ok(document(
        l,
        &format!("{} {}", l.text("commit.heading"), s.commit.oid.short(12)),
        &shell_at(c, Active::Repos, Some(repo), &body, Some(&return_to)),
    ))
}
