// SPDX-License-Identifier: MIT
//! Optional, initially folded context. Only already authorized text is used.
use super::{Layout, Locale, PATCH_BYTES, Row, Side, icon, line_diff};
use std::fmt::Write as _;

#[derive(Clone, Copy)]
pub(super) struct Gap<'a> {
    pub old: usize,
    pub new: usize,
    pub lines: &'a [line_diff::Line<'a>],
}

fn details(l: Locale, layout: Layout, gap: Gap<'_>, last: bool, capacity: usize) -> Option<String> {
    let len = gap.lines.len();
    // In a large file show the lines next to each change, labelling the
    // omitted middle explicitly. Never duplicate a whole large document.
    let (front, back) = if len <= 80 {
        (len, 0)
    } else {
        (if gap.old == 0 { 0 } else { 20 }, if last { 0 } else { 20 })
    };
    let mut html = format!(
        r#"<details class="review-context"><summary>{} {} <span>{}</span></summary>"#,
        icon("jump-down"),
        l.tr("commit.context"),
        front + back,
    );
    for index in (0..front).chain(len - back..len) {
        if index == len - back && front + back < len {
            omitted(l, &mut html, len - front - back);
        }
        let (op, bytes) = gap.lines[index];
        if op != b' ' || bytes.len() > capacity.saturating_sub(html.len()) {
            return None;
        }
        let row = Row {
            op,
            class: "context",
            text: std::str::from_utf8(bytes.strip_suffix(b"\n").unwrap_or(bytes)).ok()?,
            left: (gap.old + index + 1).to_string(),
            right: (gap.new + index + 1).to_string(),
            hidden: r#" aria-hidden="true""#,
            id: String::new(),
            selected: false,
            no_lf: !bytes.ends_with(b"\n"),
            marks: Vec::new(),
        };
        match layout {
            Layout::Unified => row.render(l, None, &mut html),
            Layout::Split => {
                html.push_str(r#"<div class="review-pair">"#);
                row.render(l, Some(Side::Left), &mut html);
                row.render(l, Some(Side::Right), &mut html);
                html.push_str("</div>");
            }
        }
    }
    if back == 0 && front < len {
        omitted(l, &mut html, len - front);
    }
    html.push_str("</details>");
    (html.len() <= capacity).then_some(html)
}

fn omitted(l: Locale, html: &mut String, count: usize) {
    let caption = l.named("commit.context_skipped", "{count}", &count.to_string());
    let _ = write!(html, r#"<div class="review-skipped">⋯ {caption} ⋯</div>"#);
}

pub(super) fn insert(
    l: Locale,
    layout: Layout,
    html: &mut String,
    line_end: &mut Option<usize>,
    gaps: Vec<(usize, Gap<'_>)>,
) {
    let mut space = (PATCH_BYTES - html.len()).min(96 * 1024);
    let mut output = String::new();
    let mut copied = 0;
    let original_end = *line_end;
    for (offset, gap) in gaps {
        if space < 256 {
            break;
        }
        if gap.lines.is_empty() {
            continue;
        }
        let Some(extra) = details(l, layout, gap, offset == html.len(), space) else {
            continue;
        };
        output.push_str(&html[copied..offset]);
        output.push_str(&extra);
        copied = offset;
        space -= extra.len();
        // When the selected line ends exactly at the start of the gap,
        // its thread goes before the disclosure.
        if original_end.is_some_and(|end| offset < end) {
            if let Some(end) = line_end {
                *end += extra.len();
            }
        }
    }
    if copied != 0 || !output.is_empty() {
        output.push_str(&html[copied..]);
        *html = output;
    }
}
