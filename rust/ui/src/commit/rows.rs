// SPDX-License-Identifier: MIT
//! Admit rows once in Git order. Presentation can pair and highlight them,
//! but never changes which positions can be cited by a review.
use super::{Layout, Preview, alignment, line_diff};
use crate::{Locale, icon, pr, source};
use std::fmt::Write as _;
use std::ops::Range;

const PATCH_BYTES: usize = 480 * 1024;
mod context;
use context::Gap;

struct Block<'a> {
    header: String,
    lines: &'a [line_diff::Line<'a>],
    rows: Vec<Row<'a>>,
    before: Gap<'a>,
}

struct Row<'a> {
    op: u8,
    class: &'static str,
    text: &'a str,
    left: String,
    right: String,
    hidden: &'static str,
    id: String,
    selected: bool,
    no_lf: bool,
    marks: Vec<Range<usize>>,
}

enum Side {
    Left,
    Right,
}

const CURRENT: &str = r#" aria-current="true""#;

impl Row<'_> {
    fn render(&self, l: Locale, side: Option<Side>, out: &mut String) {
        let split = side.is_some();
        let current = if self.selected { CURRENT } else { "" };
        let _ = write!(
            out,
            r#"<div class="review-row {}"{}{current}><span class="review-nums"{}>"#,
            self.class, self.id, self.hidden
        );
        if !matches!(side, Some(Side::Right)) {
            let _ = write!(out, "<i>{}</i>", self.left);
        }
        if !matches!(side, Some(Side::Left)) {
            let _ = write!(out, "<i>{}</i>", self.right);
        }
        let _ = write!(out, "</span><code>{}", self.op as char);
        let mut start = 0;
        for span in &self.marks {
            append_text(out, &self.text[start..span.start]);
            out.push_str("<mark>");
            append_text(out, &self.text[span.clone()]);
            out.push_str("</mark>");
            start = span.end;
        }
        append_text(out, &self.text[start..]);
        out.push_str("</code>");
        if !split {
            out.push_str("</div>");
        }
        if self.no_lf {
            let _ = write!(
                out,
                r#"<div class="review-eof">\ {}</div>"#,
                l.tr("commit.newline")
            );
        }
        if split {
            out.push_str("</div>");
        }
    }
}

fn append_text(out: &mut String, text: &str) {
    out.push_str(&source::code_text(text).replace('\r', "␍"));
}

fn hunk_heading(l: Locale, out: &mut String, header: &str, n: usize, total: usize) {
    if total == 1 {
        let _ = write!(out, r#"<div class="review-hunk">{header}</div>"#);
        return;
    }
    let _ = write!(
        out,
        r#"<div class="review-hunk" id="hunk-{n}"><span>{header}</span><span class="review-jumps">"#
    );
    for (prev, key, symbol) in [
        (true, "commit.prev_hunk", "jump-up"),
        (false, "commit.next_hunk", "jump-down"),
    ] {
        if !prev {
            let _ = write!(out, "<span>{n} / {total}</span>");
        }
        if (prev && n == 1) || (!prev && n == total) {
            let _ = write!(out, r#"<span aria-hidden="true">{}</span>"#, icon(symbol));
            continue;
        }
        let to = if prev { n - 1 } else { n + 1 };
        let label = l.tr(key);
        let _ = write!(
            out,
            r##"<a href="#hunk-{to}" title="{label}" aria-label="{label}">{}</a>"##,
            icon(symbol)
        );
    }
    out.push_str("</span></div>");
}

fn decorate<'a>(
    l: Locale,
    layout: Layout,
    blocks: &mut [Block<'a>],
    tail: Gap<'a>,
    out: &mut Preview,
) {
    if blocks.is_empty() {
        return;
    }
    let mut budget = alignment::BUDGET;
    let mut html = String::new();
    let mut line_end = None;
    let mut gaps = Vec::new();
    let total = blocks.len();
    if layout == Layout::Split {
        let _ = write!(
            html,
            r#"<div class="review-sides"><span>{}</span><span>{}</span></div>"#,
            l.tr("history.before"),
            l.tr("history.after")
        );
    }
    for (index, block) in blocks.iter_mut().enumerate() {
        gaps.push((html.len(), block.before));
        hunk_heading(l, &mut html, &block.header, index + 1, total);
        let rows = &mut block.rows;
        let pairs = alignment::pairs(block.lines, &mut budget);
        for &(left, right) in &pairs {
            if let (Some(a), Some(b)) = (left, right) {
                if a != b {
                    for (old, new) in alignment::highlights(rows[a].text, rows[b].text, &mut budget)
                    {
                        if !old.is_empty() {
                            rows[a].marks.push(old);
                        }
                        if !new.is_empty() {
                            rows[b].marks.push(new);
                        }
                    }
                }
            }
        }
        match layout {
            Layout::Unified => {
                for row in rows {
                    row.render(l, None, &mut html);
                    if row.selected {
                        line_end = Some(html.len());
                    }
                }
            }
            Layout::Split => {
                for (left, right) in pairs {
                    html.push_str(r#"<div class="review-pair">"#);
                    if let Some(i) = left {
                        rows[i].render(l, Some(Side::Left), &mut html);
                    }
                    if let Some(i) = right {
                        rows[i].render(l, Some(Side::Right), &mut html);
                    }
                    html.push_str("</div>");
                    if left.is_some_and(|i| rows[i].selected)
                        || right.is_some_and(|i| rows[i].selected)
                    {
                        line_end = Some(html.len());
                    }
                }
            }
        }
        // Keep the entire canonical comparison (and its inline editor)
        // instead of truncating earlier when two columns add too much markup.
        if html.len() > PATCH_BYTES {
            return;
        }
    }
    if !out.limited {
        gaps.push((html.len(), tail));
    }
    context::insert(l, layout, &mut html, &mut line_end, gaps);
    out.layout = layout;
    out.html = html;
    out.line_end = line_end;
}

impl Preview {
    pub(crate) fn preview(
        l: Locale,
        before: &str,
        after: &str,
        links: Option<(&str, &str)>,
        review: Option<(&pr::Annotations, usize)>,
        layout: Option<Layout>,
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
            layout: Layout::Unified,
            html: String::new(),
            counts: Some((plus, minus)),
            first_added: None,
            limited: false,
            line_end: None,
            threaded_lines: Default::default(),
        };
        let mut used = 0;
        let mut reserved = 0;
        let mut admitted = Vec::new();
        let mut tail = Gap {
            old: 0,
            new: 0,
            lines: &lines,
        };
        // Reserve room for the rest of the response. Include complete rows
        // only, and always label an incomplete preview.
        for hunk in line_diff::hunks(&lines) {
            let (mut old, mut new) = (hunk.old, hunk.new);
            let mut rows = Vec::new();
            // A keyboard stop for each side per hunk, even for long changes.
            let (mut first_add, mut first_delete) = (true, true);
            for &(op, bytes) in hunk.lines {
                used += 1;
                if used > 1800 {
                    out.limited = true;
                    break;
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
                let mut threaded_line = None;
                let mut extra = 0;
                if let Some((notes, file)) = review.filter(|_| op == b'+' || op == b'-') {
                    let added = op == b'+';
                    let line = pr::Line {
                        file,
                        added,
                        number: if added { new } else { old },
                    };
                    selected = notes.selected == Some(line);
                    threaded_line = notes.by_line.contains_key(&line).then_some(line);
                    id = format!(r#" id="{}""#, line.tag());
                    let label = if added { &mut right } else { &mut left };
                    *label = notes.number(l, line);
                    // The same set of lines must be reachable in both languages
                    // and after another comment adds a marker to an earlier row.
                    extra = id.len() + label.len() + if selected { CURRENT.len() } else { 0 };
                }
                let raw = bytes.strip_suffix(b"\n").unwrap_or(bytes);
                // Keep CR visible, including CRLF-only changes. Splitting
                // valid UTF-8 at ASCII LF cannot divide a code point.
                let text = std::str::from_utf8(raw).expect("line of UTF-8 input");
                let entry = Row {
                    op,
                    class,
                    text,
                    left,
                    right,
                    hidden,
                    id,
                    selected,
                    no_lf: !bytes.ends_with(b"\n"),
                    marks: Vec::new(),
                };
                let mut row = String::new();
                entry.render(l, None, &mut row);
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
                if reserved + row_budget + 128 > PATCH_BYTES {
                    out.limited = true;
                    break;
                }
                if rows.is_empty() {
                    let start = out.html.len();
                    let _ = write!(
                        out.html,
                        r#"<div class="review-hunk">{}</div>"#,
                        hunk.header()
                    );
                    reserved += out.html.len() - start;
                }
                reserved += row_budget;
                if let Some(line) = threaded_line {
                    out.threaded_lines.insert(line);
                }
                if op == b'+' {
                    out.first_added.get_or_insert(new);
                }
                out.html.push_str(&row);
                rows.push(entry);
                if selected {
                    out.line_end = Some(out.html.len());
                }
            }
            if !rows.is_empty() {
                let gap = hunk.old - tail.old;
                admitted.push(Block {
                    header: hunk.header(),
                    lines: &hunk.lines[..rows.len()],
                    rows,
                    before: Gap {
                        lines: &tail.lines[..gap],
                        ..tail
                    },
                });
                tail = Gap {
                    old: hunk.old + hunk.removed_span,
                    new: hunk.new + hunk.added_span,
                    lines: &tail.lines[gap + hunk.lines.len()..],
                };
            }
            if out.limited {
                break;
            }
        }
        if links.is_some() && out.limited {
            return Self::message(l, "commit.limited");
        }
        if let Some(layout) = layout {
            decorate(l, layout, &mut admitted, tail, &mut out);
        }
        out
    }
}
