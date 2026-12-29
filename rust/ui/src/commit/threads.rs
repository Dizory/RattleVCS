// SPDX-License-Identifier: MIT
use super::{Change, Locale, escape, icon, pr};
use std::collections::BTreeSet;
use std::fmt::Write as _;

pub(super) struct Navigation<'a> {
    files: &'a [Change<'a>],
    notes: &'a pr::Annotations,
    lines: Vec<pr::Line>,
    next: Option<pr::Line>,
    open: usize,
}

fn position(line: pr::Line) -> (usize, usize, bool) {
    (line.file, line.number, line.added)
}

impl<'a> Navigation<'a> {
    pub(super) fn new(
        files: &'a [Change<'a>],
        selected: usize,
        threaded_lines: &BTreeSet<pr::Line>,
        notes: &'a pr::Annotations,
    ) -> Self {
        let mut lines: Vec<_> = notes
            .by_line
            .keys()
            .copied()
            .filter(|&line| {
                if !(1..=256).contains(&line.file) || !(1..=100_000).contains(&line.number) {
                    return false;
                }
                if line.index() == selected {
                    return threaded_lines.contains(&line);
                }
                // Only the selected patch is read. Other files can be
                // checked against the tree diff, including which side exists.
                files.get(line.index()).is_some_and(|file| {
                    (if line.added { file.after } else { file.before })
                        .is_some_and(|mode| matches!(mode, 0o100644 | 0o100755 | 0o120000))
                })
            })
            .collect();
        lines.sort_unstable_by_key(|&line| position(line));
        let open_lines = || {
            lines
                .iter()
                .copied()
                .filter(|line| !notes.resolved.contains(line))
        };
        let open = open_lines().count();
        let mut targets = open_lines().filter(|&line| Some(line) != notes.selected);
        let next = targets
            .find(|&line| {
                notes.selected.map_or(line.index() >= selected, |current| {
                    position(line) > position(current)
                })
            })
            .or_else(|| open_lines().find(|&line| Some(line) != notes.selected));
        Self {
            files,
            notes,
            lines,
            next,
            open,
        }
    }

    pub(super) fn render(&self, l: Locale, out: &mut String) {
        if self.lines.is_empty() {
            return;
        }
        let count = pr::thread_counts(l, self.open, self.lines.len());
        let _ = write!(
            out,
            r#"<nav class="pr-thread-nav" aria-label="{}"><details><summary>{}<span class="pr-thread-caption">{}</span><span class="pr-thread-tally">{count}</span>{}</summary>"#,
            l.tr("pull.thread_navigation"),
            icon("comment"),
            l.tr("pull.thread_navigation"),
            icon("jump-down")
        );
        if self.open > 0 && self.open < self.lines.len() {
            let _ = write!(
                out,
                r#"<label class="pr-thread-filter"><input type="checkbox" aria-controls="pr-thread-list">{}</label>"#,
                l.tr("pull.thread_filter")
            );
        }
        out.push_str(r#"<ul id="pr-thread-list">"#);
        for &line in &self.lines {
            let href = target(line);
            let current = if self.notes.selected == Some(line) {
                r#" aria-current="location""#
            } else {
                ""
            };
            let path = path_label(self.files[line.index()].path);
            let (sign, side) = if line.added {
                ('+', "pull.line_added")
            } else {
                ('−', "pull.line_deleted")
            };
            let description = l.named(side, "{line}", &line.number.to_string());
            let resolved = self.notes.resolved.contains(&line);
            let state = l.tr(if resolved {
                "pull.thread_resolved"
            } else {
                "pull.thread_open"
            });
            let mark = if resolved {
                icon("check")
            } else {
                r#"<span class="pr-thread-open-dot" aria-hidden="true"></span>"#.to_owned()
            };
            let number = line.number;
            let status = if resolved {
                r#" class="is-resolved""#
            } else {
                ""
            };
            let excerpt = self
                .notes
                .subjects
                .get(&line)
                .map_or_else(String::new, |s| escape(s));
            let _ = write!(
                out,
                r#"<li{status}><a href="{href}"{current}>{mark}<bdi translate="no">{path}</bdi><code aria-hidden="true">{sign}{number}</code><span class="sr-only">{description} · {state}</span><span class="pr-thread-excerpt" dir="auto">{excerpt}</span></a></li>"#
            );
        }
        out.push_str("</ul></details>");
        self.render_next(l, out);
        out.push_str("</nav>");
    }

    pub(super) fn render_next(&self, l: Locale, out: &mut String) {
        if let Some(line) = self.next {
            let label = l.tr("pull.thread_next");
            let _ = write!(
                out,
                r#"<a class="pr-thread-next" href="{}" title="{label}" aria-label="{label}">{}</a>"#,
                target(line),
                icon("arrow")
            );
        }
    }
}

fn target(line: pr::Line) -> String {
    // Replace the file and line query without changing the review version path.
    format!("?{}#{}", escape(&line.query()), line.tag())
}

fn path_label(path: &str) -> String {
    // A reply may cite a long Git path. Preserve the start and filename
    // without duplicating potentially large paths for every conversation.
    if path.len() <= 96 {
        return escape(path);
    }
    let end = (0..=32).rfind(|&n| path.is_char_boundary(n)).unwrap_or(0);
    let start = (path.len() - 64..=path.len())
        .find(|&n| path.is_char_boundary(n))
        .unwrap_or(path.len());
    format!("{}…{}", escape(&path[..end]), escape(&path[start..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_open_conversation_does_not_link_to_itself() {
        let open = pr::Line::parse("file=1&line=R1").unwrap();
        let resolved = pr::Line::parse("file=1&line=R2").unwrap();
        let files = [Change {
            path: "README.md",
            before: None,
            after: Some(0o100644),
        }];
        let mut notes = pr::Annotations {
            selected: Some(open),
            by_line: [(open, 10), (resolved, 5)].into(),
            resolved: [resolved].into(),
            ..Default::default()
        };
        let shown = [open, resolved].into();
        let nav = Navigation::new(&files, 0, &shown, &notes);
        assert_eq!(nav.open, 1);
        assert_eq!(nav.next, None);
        notes.selected = Some(resolved);
        let nav = Navigation::new(&files, 0, &shown, &notes);
        assert_eq!(nav.next, Some(open));
        notes.resolved.insert(open);
        let nav = Navigation::new(&files, 0, &shown, &notes);
        assert_eq!(nav.open, 0);
        assert_eq!(nav.next, None);
        assert_eq!(nav.lines, [open, resolved]);
    }

    #[test]
    fn long_path_labels_keep_utf8_boundaries_and_escape_html() {
        let path = format!("src/{}<main>.rs", "🍂".repeat(256));
        let label = path_label(&path);
        assert!(label.starts_with("src/"));
        assert!(label.contains('…'));
        assert!(label.ends_with("&lt;main&gt;.rs"));
        assert!(label.len() < 120);
    }
}
