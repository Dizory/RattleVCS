// SPDX-License-Identifier: MIT
//! The conversation timeline is paginated. Its counts and links must
//! reflect later replies as well, including on earlier pages.
use super::*;

struct Group {
    revision: Option<u32>,
    total: usize,
    open: usize,
    target: Line,
}

#[derive(Default)]
pub struct ThreadOverview {
    groups: Vec<Group>,
    reopened: BTreeSet<u32>,
}

impl ThreadOverview {
    pub fn new(slug: Slug<'_>, id: NonZeroU64, latest: u32, comments: &[Comment<'_>]) -> Self {
        let base = link(slug, id);
        let mut grouped = BTreeMap::<Option<u32>, Vec<Comment<'_>>>::new();
        let mut out = Self::default();
        for &comment in comments.iter().take(128) {
            let note = state::event(comment.body).map_or(comment.body, |(_, _, note)| note);
            let revision = comment_revision(&base, note);
            if revision.is_none_or(|n| n <= latest) {
                grouped.entry(revision).or_default().push(comment);
            }
        }
        // Newest first, then the comparison at opening. The first open
        // line in a group follows the same order as the file navigator.
        for (revision, notes) in grouped.into_iter().rev() {
            let path = review_url(&base, revision);
            let threads = state::collect(&path, &notes, None);
            let Some((&target, _)) = threads
                .by_line
                .iter()
                .min_by_key(|(line, (s, _))| (s.resolved, line.file, line.number, line.added))
            else {
                continue;
            };
            out.reopened.extend(threads.reopened);
            out.groups.push(Group {
                revision,
                total: threads.by_line.len(),
                open: threads
                    .by_line
                    .values()
                    .filter(|(s, _)| !s.resolved)
                    .count(),
                target,
            });
        }
        out
    }

    pub(in crate::pr) fn reopened(&self, number: u32) -> bool {
        self.reopened.contains(&number)
    }

    pub(in crate::pr) fn render(&self, l: Locale, base: &str) -> String {
        let Some(latest) = self.groups.first() else {
            return String::new();
        };
        let open = self.groups.iter().map(|g| g.open).sum();
        let total = self.groups.iter().map(|g| g.total).sum();
        let label = l.tr("pull.thread_navigation");
        let text = counts(l, open, total);
        let symbol = icon(if open > 0 { "comment" } else { "check" });
        let mut html = format!(r#"<nav class="pr-thread-overview" aria-label="{label}">"#);
        let href = |g: &Group| escape(&g.target.url(&review_url(base, g.revision)));
        let title = format!(r#"{symbol}{label}<span>{text}</span>"#);
        if self.groups.len() > 1 {
            let _ = write!(
                html,
                r#"<details><summary>{title}{}</summary><ul>"#,
                icon("jump-down")
            );
            for g in &self.groups {
                let _ = write!(
                    html,
                    r#"<li><a href="{}">{}<span>{}</span>{}</a></li>"#,
                    href(g),
                    tabs::revision_label(l, g.revision),
                    counts(l, g.open, g.total),
                    icon("arrow")
                );
            }
            html.push_str("</ul></details>");
        } else {
            let _ = write!(html, r#"<div>{title}</div>"#);
        }
        let (first, key) = match self.groups.iter().find(|g| g.open > 0) {
            Some(group) => (group, "pull.thread_jump"),
            None => (latest, "pull.thread_view"),
        };
        let _ = write!(
            html,
            r#"<a class="pr-thread-jump" href="{}">{}{}</a></nav>"#,
            href(first),
            l.tr(key),
            icon("arrow")
        );
        html
    }
}
