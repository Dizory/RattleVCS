// SPDX-License-Identifier: MIT
//! A pinned first-parent comparison. Only the selected patch is rendered.
use crate::{
    code::{self, Oid},
    *,
};
#[path = "../../line_diff.rs"]
mod line_diff;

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
    pub annotations: Option<&'a pr::Annotations>,
}

pub(super) fn file_link(base: &str, index: usize) -> String {
    let separator = if base.contains('?') { "&amp;" } else { "?" };
    format!("{base}{separator}file={}#patch", index + 1)
}

fn file_list(l: Locale, s: &Files<'_>, base: &str) -> String {
    let mut out = format!(
        r#"<nav class="panel review-files" aria-labelledby="review-files-title">
        <header class="panel-header"><h2 id="review-files-title">{}</h2><span class="count">{}</span></header>
        <ul>"#,
        l.tr("commit.changes"),
        s.files.len()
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

pub(super) struct Preview {
    html: String,
    counts: Option<(usize, usize)>,
    first_added: Option<usize>,
    limited: bool,
    pub(crate) line_end: Option<usize>,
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

    pub(super) fn wrap(&self, l: Locale, out: &mut String) {
        if self.counts.is_some() {
            let _ = write!(
                out,
                r#"<label><input id="review-wrap" type="checkbox"> {}</label>"#,
                l.tr("commit.wrap")
            );
        }
    }

    pub(super) fn body(&self, l: Locale, label: &str, out: &mut String) {
        if self.counts.is_some() {
            let _ = write!(
                out,
                r#"<div class="review-scroll" role="region" aria-label="{}" tabindex="0"><div class="review-code">{}</div></div>"#,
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
            html: format!(r#"<p class="review-note">{}</p>"#, locale.tr(key)),
            counts: None,
            first_added: None,
            limited: false,
            line_end: None,
        }
    }

    pub(super) fn text(l: Locale, before: &str, after: &str, links: Option<(&str, &str)>) -> Self {
        Self::preview(l, before, after, links, None)
    }

    pub(crate) fn annotated(
        l: Locale,
        before: &str,
        after: &str,
        notes: &pr::Annotations,
        file: usize,
    ) -> Self {
        Self::preview(l, before, after, None, Some((notes, file)))
    }

    fn preview(
        l: Locale,
        before: &str,
        after: &str,
        links: Option<(&str, &str)>,
        review: Option<(&pr::Annotations, usize)>,
    ) -> Self {
        // Source pages count lone CR as a line break, unified diffs only count LF.
        let targets = links.map(|(left, right)| {
            let exact = |text: &str| !text.replace("\r\n", "").contains('\r');
            (exact(before).then_some(left), exact(after).then_some(right))
        });
        let number = |url: Option<&str>, n: usize, side: &str, first: &mut bool| {
            let Some(url) = url.filter(|_| n <= source::MAX_LINE_LINKS) else {
                return n.to_string();
            };
            let line = l.named("search.line", "{line}", &n.to_string());
            let tab = if std::mem::take(first) {
                ""
            } else {
                r#" tabindex="-1""#
            };
            format!(
                r#"<a href="{url}#L{n}"{tab} aria-label="{} · {line}">{n}</a>"#,
                l.tr(side)
            )
        };
        let hidden = if targets.is_none() && review.is_none() {
            r#" aria-hidden="true""#
        } else {
            ""
        };
        if before.is_empty() && after.is_empty() {
            return Self::message(l, "commit.empty_file");
        }
        let mut budget = line_diff::COMPARISON_BUDGET;
        let Ok(lines) = line_diff::edits(before.as_bytes(), after.as_bytes(), &mut budget, true)
        else {
            return Self::message(l, "commit.limited");
        };
        let plus = lines.iter().filter(|(op, _)| *op == b'+').count();
        let minus = lines.iter().filter(|(op, _)| *op == b'-').count();
        let mut out = Self {
            html: String::new(),
            counts: Some((plus, minus)),
            first_added: None,
            limited: false,
            line_end: None,
        };
        let mut used = 0;
        let mut reserved = 0;
        // Reserve room for the rest of the response. Include complete rows
        // only, and always label an incomplete preview.
        'hunks: for hunk in line_diff::hunks(&lines) {
            let (mut old, mut new) = (hunk.old, hunk.new);
            let mut first = true;
            // A keyboard stop for each side per hunk, even for long changes.
            let (mut first_add, mut first_delete) = (true, true);
            for &(op, bytes) in hunk.lines {
                used += 1;
                if used > 1800 {
                    out.limited = true;
                    break 'hunks;
                }
                let (class, mut left, mut right) = match op {
                    b'+' => {
                        new += 1;
                        (
                            "plus",
                            String::new(),
                            number(
                                targets.and_then(|t| t.1),
                                new,
                                "history.after",
                                &mut first_add,
                            ),
                        )
                    }
                    b'-' => {
                        old += 1;
                        (
                            "minus",
                            number(
                                targets.and_then(|t| t.0),
                                old,
                                "history.before",
                                &mut first_delete,
                            ),
                            String::new(),
                        )
                    }
                    _ => {
                        old += 1;
                        new += 1;
                        ("context", old.to_string(), new.to_string())
                    }
                };
                let mut id = String::new();
                let mut selected = false;
                let mut extra = 0;
                if let Some((notes, file)) = review.filter(|_| op == b'+' || op == b'-') {
                    let added = op == b'+';
                    let line = pr::Line {
                        file,
                        added,
                        number: if added { new } else { old },
                    };
                    selected = notes.selected == Some(line);
                    id = format!(r#" id="{}""#, line.tag());
                    let label = if added { &mut right } else { &mut left };
                    *label = notes.number(l, line);
                    // The same set of lines must be reachable in both languages
                    // and after another comment adds a marker to an earlier row.
                    extra = id.len() + label.len();
                }
                let raw = bytes.strip_suffix(b"\n").unwrap_or(bytes);
                // Keep CR visible, including CRLF-only changes. Splitting
                // valid UTF-8 at ASCII LF cannot divide a code point.
                let text = std::str::from_utf8(raw).expect("line of UTF-8 input");
                let text = source::code_text(text).replace('\r', "␍");
                let mut row = format!(
                    r#"<div class="review-row {class}"{id}><span class="review-nums"{hidden}><i>{left}</i><i>{right}</i></span><code>{}{text}</code></div>"#,
                    op as char
                );
                if !bytes.ends_with(b"\n") {
                    let _ = write!(
                        row,
                        r#"<div class="review-eof">\ {}</div>"#,
                        l.tr("commit.newline")
                    );
                }
                // Use constant costs for localized line links and EOF labels.
                let mut row_budget = row.len();
                if review.is_some() {
                    if extra > 0 {
                        row_budget = row_budget - extra + 132
                    }
                    if !bytes.ends_with(b"\n") {
                        row_budget = row_budget - l.tr("commit.newline").len() + 96
                    }
                }
                if reserved + row_budget + 128 > 480 * 1024 {
                    out.limited = true;
                    break 'hunks;
                }
                if first {
                    let start = out.html.len();
                    let _ = write!(
                        out.html,
                        r#"<div class="review-hunk">{}</div>"#,
                        hunk.header()
                    );
                    reserved += out.html.len() - start;
                    first = false;
                }
                reserved += row_budget;
                if op == b'+' {
                    out.first_added.get_or_insert(new);
                }
                out.html.push_str(&row);
                if selected {
                    out.line_end = Some(out.html.len());
                }
            }
        }
        if links.is_some() && out.limited {
            return Self::message(l, "commit.limited");
        }
        out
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
        Patch::Text { before, after } => match s.annotations {
            Some(notes) => Preview::annotated(l, before, after, notes, s.selected + 1),
            None => Preview::text(l, before, after, None),
        },
        Patch::Binary => Preview::message(l, "commit.binary"),
        Patch::Lfs => Preview::message(l, "commit.lfs"),
        Patch::Limited => Preview::message(l, "commit.limited"),
        Patch::ModeOnly => Preview::message(l, "commit.mode"),
    };
    if let Some(notes) = s.annotations.filter(|notes| notes.selected.is_some()) {
        let end = view.line_end.ok_or(Denial::UnknownRepository)?;
        view.html.insert_str(end, &notes.thread);
    }
    let mut out = format!(
        r#"<section id="patch" class="panel review-patch" aria-labelledby="patch-title">
        <header class="panel-header"><h2 id="patch-title"><bdi translate="no">{}</bdi></h2>"#,
        escape(file.path)
    );
    view.counts(&mut out);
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
    view.wrap(l, &mut out);
    if s.source_links {
        source_links(l, s, file, &view, &mut out);
    }
    out.push_str("</div>");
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
    let base = escape(&url(s.repo.slug, s.branch, s.tip, s.commit.oid));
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
        &shell(c, Active::Repos, Some(repo), &body),
    ))
}
