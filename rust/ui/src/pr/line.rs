// SPDX-License-Identifier: MIT
//! A review comment is a normal schema-6 reply with a readable Markdown
//! link. Only canonical self-links into this PR's recorded patch are
//! interpreted here. They are user content and never an authorization fact.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

mod overview;
mod state;
pub use overview::ThreadOverview;
pub use state::{ThreadAction, ThreadState, reserved_reply, thread_event, thread_state};

pub(crate) fn counts(l: Locale, open: usize, total: usize) -> String {
    l.tr("pull.thread_open_count")
        .replace("{count}", &open.to_string())
        .replace("{total}", &total.to_string())
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Line {
    pub(crate) file: usize, // one-based
    pub(crate) added: bool,
    pub(crate) number: usize,
}

impl Line {
    pub fn parse(query: &str) -> Option<Self> {
        fn decimal(s: &str, max: usize) -> Option<usize> {
            if s.starts_with('0') || s.len() > 6 || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            s.parse().ok().filter(|n| (1..=max).contains(n))
        }
        let (file, side) = query.strip_prefix("file=")?.split_once("&line=")?;
        let added = match side.as_bytes().first()? {
            b'R' => true,
            b'L' => false,
            _ => return None,
        };
        Some(Self {
            file: decimal(file, 256)?,
            added,
            number: decimal(&side[1..], 100_000)?,
        })
    }

    pub fn index(self) -> usize {
        self.file - 1
    }

    pub(crate) fn tag(self) -> String {
        format!("{}{}", if self.added { 'R' } else { 'L' }, self.number)
    }

    fn label(self) -> String {
        format!("{}{}", if self.added { '+' } else { '-' }, self.number)
    }

    pub fn query(self) -> String {
        format!("file={}&line={}", self.file, self.tag())
    }

    fn url(self, base: &str) -> String {
        format!("{base}/files?{}#{}", self.query(), self.tag())
    }

    // Keep even long, unusual Git paths from consuming the reply budget or
    // introducing Markdown delimiters. The link still carries the exact index.
    fn prefix(self, base: &str, path: &str) -> String {
        let title = if !path.is_empty()
            && path.len() <= 120
            && path
                .chars()
                .all(|c| c.is_alphanumeric() || " ./_+-".contains(c))
        {
            path.to_owned()
        } else {
            format!("file {}", self.file)
        };
        format!("[{title}:{}]({})\n\n", self.label(), self.url(base))
    }

    /// The caller has read the immutable PR pair, checked the viewer and
    /// selected this file from the canonical tree diff. Verify that the exact
    /// changed line is present and within the same preview bounds as the UI.
    pub fn checked_prefix(
        self,
        slug: Slug<'_>,
        id: NonZeroU64,
        path: &str,
        patch: commit::Patch<'_>,
    ) -> Option<String> {
        self.versioned_prefix(slug, id, path, patch, None)
    }

    pub fn versioned_prefix(
        self,
        slug: Slug<'_>,
        id: NonZeroU64,
        path: &str,
        patch: commit::Patch<'_>,
        revision: Option<u32>,
    ) -> Option<String> {
        if revision.is_some_and(|number| !(1..=32).contains(&number)) {
            return None;
        }
        let commit::Patch::Text { before, after } = patch else {
            return None;
        };
        let notes = Annotations {
            selected: Some(self),
            ..Default::default()
        };
        let preview = commit::Preview::annotated(Locale::En, before, after, &notes, self.file);
        preview.line_end?;
        Some(self.prefix(&review_url(&link(slug, id), revision), path))
    }
}

fn reference<'a>(base: &str, text: &'a str) -> Option<(Line, &'a str, &'a str)> {
    let (header, body) = text.strip_prefix('[')?.split_once("\n\n")?;
    if body.trim().is_empty() {
        return None;
    }
    let (caption, target) = header.strip_suffix(')')?.split_once("](")?;
    let (path, _) = caption.rsplit_once(':')?;
    let (query, _) = target
        .strip_prefix(base)?
        .strip_prefix("/files?")?
        .split_once('#')?;
    let line = Line::parse(query)?;
    text.starts_with(&line.prefix(base, path))
        .then_some((line, caption, body))
}

fn comment_revision(base: &str, text: &str) -> Option<u32> {
    let (_, target) = text.split_once("](")?;
    let (version, _) = target
        .strip_prefix(base)?
        .strip_prefix("/revisions/")?
        .split_once('/')?;
    let number: u32 = version.parse().ok()?;
    ((1..=32).contains(&number) && version == number.to_string()).then_some(number)
}

pub(super) fn comment(
    l: Locale,
    repo: RepoChrome<'_>,
    base: &str,
    text: &str,
    versioned: bool,
    reopened: bool,
) -> String {
    let render = |s| comment_markdown::render(s, repo.slug, "pulls", l);
    if repo.features.compare && !repo.features.large {
        let event = state::event(text);
        let note = event.map_or(text, |(_, _, note)| note);
        let revision = comment_revision(base, note);
        let reviewed = review_url(base, revision);
        if let Some((line, caption, body)) = reference(&reviewed, note) {
            let version = if versioned || revision.is_some() {
                format!(
                    r#"<span class="pr-diff-version">{}</span>"#,
                    tabs::revision_label(l, revision)
                )
            } else {
                String::new()
            };
            let content = if let Some((action, _, _)) = event {
                change_label(l, action)
            } else if reopened {
                change_label(l, ThreadAction::Reopen) + &render(body)
            } else {
                render(body)
            };
            return format!(
                r#"<a class="pr-diff-link" href="{}">{}<bdi>{}</bdi>{version}</a>{}"#,
                escape(&line.url(&reviewed)),
                icon("file"),
                escape(caption),
                content
            );
        }
    }
    render(text)
}

fn change_label(l: Locale, action: ThreadAction) -> String {
    let (key, symbol) = match action {
        ThreadAction::Resolve => ("pull.thread_did_resolve", "check"),
        ThreadAction::Reopen => ("pull.thread_did_reopen", "reopen"),
    };
    format!(
        r#"<span class="pr-thread-change" data-change="{}">{}{}</span>"#,
        action.value(),
        icon(symbol),
        l.tr(key)
    )
}

#[derive(Default)]
pub struct ReviewLines<'a> {
    pub selected: Option<Line>,
    pub comments: &'a [Comment<'a>],
    pub can_comment: bool,
    /// The current comparison was witnessed by the owner for a formal review.
    pub can_review: bool,
    /// True for the owner and contributors with write access to this repository.
    pub can_manage: bool,
    /// Personal viewed-file preference, one bit per file in this exact revision.
    pub viewed: [u8; 32],
}

#[derive(Default)]
pub(crate) struct Annotations {
    pub selected: Option<Line>,
    pub thread: String,
    pub(crate) thread_header_end: usize,
    pub can_comment: bool,
    pub by_line: BTreeMap<Line, usize>,
    pub(crate) subjects: BTreeMap<Line, String>,
    pub(crate) resolved: BTreeSet<Line>,
    pub by_file: BTreeMap<usize, usize>,
    pub(crate) viewed: [u8; 32],
}

impl Annotations {
    pub(crate) fn viewed(&self, index: usize) -> bool {
        self.viewed
            .get(index / 8)
            .is_some_and(|byte| byte & (1 << (index % 8)) != 0)
    }

    pub(super) fn new(
        c: Chrome<'_>,
        slug: Slug<'_>,
        p: Pull<'_>,
        review: &compare::Review<'_>,
        data: ReviewLines<'_>,
        revision: Option<u32>,
    ) -> Result<Self, Denial> {
        let base = link(slug, p.id);
        let reviewed = review_url(&base, revision);
        let mut result = Self {
            selected: data.selected,
            viewed: data.viewed,
            can_comment: p.state == State::Open && data.can_comment && p.comment_count < 128,
            ..Default::default()
        };
        let threads = state::collect(&reviewed, data.comments, data.selected);
        for (&line, &body) in &threads.subjects {
            let first = body.trim().lines().next().unwrap_or_default();
            let text = if let Some((end, _)) = first.char_indices().nth(88) {
                format!("{}…", &first[..end])
            } else {
                first.to_owned()
            };
            result.subjects.insert(line, text);
        }
        for (&line, (state, count)) in &threads.by_line {
            *result.by_file.entry(line.file).or_default() += count;
            result.by_line.insert(line, *count);
            if state.resolved {
                result.resolved.insert(line);
            }
        }
        let Some(line) = data.selected else {
            return Ok(result);
        };
        let file = review
            .files
            .and_then(|files| files.get(review.selected))
            .ok_or(Denial::UnknownRepository)?;
        if line.index() != review.selected
            || !matches!(review.patch, Some(commit::Patch::Text { .. }))
        {
            return Err(Denial::UnknownRepository);
        }
        let l = c.locale;
        let cancel = format!("{reviewed}/files?file={}#{}", line.file, line.tag());
        let title = l.named(
            if line.added {
                "pull.line_added"
            } else {
                "pull.line_deleted"
            },
            "{line}",
            &line.number.to_string(),
        );
        let state = threads.by_line.get(&line).map(|t| t.0);
        let resolved = state.is_some_and(|s| s.resolved);
        let status = if resolved {
            "resolved"
        } else if state.is_some() {
            "open"
        } else {
            "new"
        };
        let fields = if result.can_comment {
            [
                csrf(c.session.csrf),
                hidden("slug", slug.0),
                hidden("id", &p.id.to_string()),
                hidden("seen", &p.comment_count.to_string()),
                hidden("review", &line.query()),
                revision_field(revision),
            ]
            .concat()
        } else {
            String::new()
        };
        let html = &mut result.thread;
        let _ = write!(
            html,
            r#"<section class="pr-inline" data-thread-state="{status}" aria-labelledby="pr-line-title">
          <header><h3 id="pr-line-title">{} {title}</h3>"#,
            icon(if resolved { "check" } else { "comment" })
        );
        if let Some(current) = state.filter(|t| {
            result.can_comment && (data.can_manage || c.session.actor.name == t.starter)
        }) {
            let (action, key) = if resolved {
                (ThreadAction::Reopen, "pull.thread_reopen")
            } else {
                (ThreadAction::Resolve, "pull.thread_resolve")
            };
            let _ = write!(
                html,
                r#"<form class="pr-thread-state" method="post" action="{}/pulls/comment">{fields}{}<button type="submit" class="btn" name="thread" value="{}">{}</button></form>"#,
                slug.url(),
                hidden("last", &current.last.to_string()),
                action.value(),
                l.tr(key)
            );
        }
        result.thread_header_end = html.len();
        let _ = write!(
            html,
            r#"<a class="pr-line-dismiss" href="{cancel}" aria-label="{}">{}</a></header>"#,
            l.tr("pull.line_close"),
            icon("close")
        );
        if !threads.selected.is_empty() {
            html.push_str(r#"<ol class="pr-inline-list">"#);
            // Bound the previews independently of Markdown amplification.
            // Every excerpt links to the full paginated conversation.
            for (note, entry) in threads.selected {
                let (_, permalink) =
                    list_search::Section::Pulls.comment_link(l, &base, note.number);
                let _ = write!(
                    html,
                    r#"<li id="pr-note-{}"><div class="pr-inline-meta">{permalink}<bdi>{}</bdi>"#,
                    note.number,
                    escape(note.author)
                );
                let (body, reopened) = match entry {
                    state::Entry::Action(action) => {
                        html.push_str(&change_label(l, action));
                        html.push_str(&time(note.created));
                        html.push_str("</div></li>");
                        continue;
                    }
                    state::Entry::Message { body, reopened } => (body, reopened),
                };
                if reopened {
                    html.push_str(&change_label(l, ThreadAction::Reopen));
                }
                html.push_str(&time(note.created));
                let rendered = comment_markdown::render(body, slug, "pulls", l);
                let preview = if rendered.len() <= 1536 {
                    rendered
                } else {
                    let end = body.char_indices().nth(180).map_or(body.len(), |(n, _)| n);
                    let more = if end < body.len() { "…" } else { "" };
                    format!(r#"<p>{}{more}</p>"#, escape(&body[..end]))
                };
                let _ = write!(
                    html,
                    r#"</div><div class="comment-markdown" dir="auto">{preview}</div></li>"#
                );
            }
            html.push_str("</ol>");
        }
        if result.can_comment {
            if resolved {
                let _ = write!(
                    html,
                    r#"<details class="pr-thread-reply"><summary>{}</summary>"#,
                    l.tr("pull.thread_reply")
                );
            }
            let prefix = line.prefix(&reviewed, file.path);
            let chars = 1000 - prefix.chars().count();
            let bytes = 2048 - prefix.len();
            let limit = l
                .tr("pull.line_limit")
                .replace("{chars}", &chars.to_string())
                .replace("{bytes}", &bytes.to_string());
            let _ = write!(
                html,
                r#"<form class="pr-response" id="pr-line-comment" method="post" action="{}/pulls/comment">
              {fields}
              <label class="sr-only" for="pr-line-body">{title}</label>
              <textarea name="body" id="pr-line-body" rows="3" maxlength="{chars}" required aria-describedby="pr-line-limit" placeholder="{}"></textarea>
              <div class="pr-inline-actions"><small id="pr-line-limit">{limit}</small><button type="submit" class="btn btn-primary">{}</button></div>
              </form>"#,
                slug.url(),
                l.tr("pull.line_write"),
                l.tr("pull.add_comment")
            );
            if resolved {
                html.push_str("</details>");
            }
        } else if data.can_comment && p.state == State::Open && p.comment_count >= 128 {
            let _ = write!(
                html,
                r#"<p class="panel-note">{}</p>"#,
                l.tr("pull.comments_full")
            );
        } else if !result.by_line.contains_key(&line) {
            let _ = write!(
                html,
                r#"<p class="panel-note">{}</p>"#,
                l.tr("pull.comments_empty")
            );
        }
        html.push_str("</section>");
        Ok(result)
    }

    pub(crate) fn number(&self, l: Locale, line: Line) -> String {
        let n = line.number;
        let key = if line.added {
            "pull.line_added"
        } else {
            "pull.line_deleted"
        };
        let mut title = l.named(key, "{line}", &n.to_string());
        let mark = if let Some(count) = self.by_line.get(&line) {
            let _ = write!(title, " · {} ({count})", l.tr("pull.comments"));
            if self.resolved.contains(&line) {
                let _ = write!(title, " · {}", l.tr("pull.thread_resolved"));
                r#" class="pr-annotated is-resolved""#
            } else {
                r#" class="pr-annotated""#
            }
        } else {
            ""
        };
        let hover = if mark.is_empty() {
            String::new()
        } else {
            format!(r#" title="{title}""#)
        };
        format!(
            r#"<a{mark} href="?{}#{}" aria-label="{title}"{hover}>{n}</a>"#,
            escape(&line.query()),
            line.tag()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_canonical_link_in_the_same_pr_gets_a_gutter_marker() {
        let base = "/r/project/pulls/42";
        let line = Line::parse("file=2&line=L17").unwrap();
        let body = line.prefix(base, "src/файл.rs") + "**Fix this**";
        assert_eq!(
            reference(base, &body),
            Some((line, "src/файл.rs:-17", "**Fix this**"))
        );
        assert!(reference("/r/project/pulls/4", &body).is_none());
        for malformed in [
            body.replace("#L17", "#R17"),
            body.replace("-17]", "+17]"),
            body.replace("file=2", "file=02"),
            body.replace("src", "<a>"),
            body.replace("](/", "](//"),
            body.replace("](/", "](https://"),
            body.replace("**Fix this**", ""),
        ] {
            assert!(reference(base, &malformed).is_none(), "{malformed}");
        }
        assert!(line.prefix(base, "a]\n(b").starts_with("[file 2:-17]"));
    }

    #[test]
    fn a_line_reference_belongs_to_one_review_version() {
        let line = Line::parse("file=2&line=R17").unwrap();
        let base = "/r/project/pulls/42";
        let selected = review_url(base, Some(2));
        let body = line.prefix(&selected, "src/doc") + "Updated";
        assert_eq!(comment_revision(base, &body), Some(2));
        assert!(reference(&selected, &body).is_some());
        assert!(reference(&review_url(base, Some(1)), &body).is_none());
        assert!(reference(base, &body).is_none());
        for invalid in ["0", "02", "+2", "33", "2?"] {
            let forged = body.replace("/revisions/2/", &format!("/revisions/{invalid}/"));
            assert!(comment_revision(base, &forged).is_none());
        }
    }
    #[test]
    fn comment_markers_and_locale_do_not_move_the_preview_boundary() {
        let added = "abcdefghijklmn\n".repeat(2200);
        let mut notes = Annotations::default();
        for n in 1..=128 {
            notes.by_line.insert(
                Line {
                    file: 1,
                    number: n,
                    added: true,
                },
                1,
            );
        }
        let preview = commit::Preview::annotated(Locale::Ru, "", &added, &notes, 1);
        let mut html = String::new();
        preview.body(Locale::Ru, "commit.patch", &mut html);
        let count = html.matches("class=\"review-row plus\"").count();
        assert!((1200..=1800).contains(&count));
        let id = NonZeroU64::new(1).unwrap();
        let slug = Slug::from_catalog("demo").unwrap();
        let patch = commit::Patch::Text {
            before: "",
            after: &added,
        };
        for n in [count, count + 1] {
            let line = Line {
                file: 1,
                number: n,
                added: true,
            };
            assert_eq!(
                line.checked_prefix(slug, id, "a", patch).is_some(),
                n == count
            );
        }
    }

    #[test]
    fn only_displayed_edits_on_the_correct_side_can_be_selected() {
        let slug = Slug::from_catalog("project").unwrap();
        let id = NonZeroU64::new(1).unwrap();
        let patch = commit::Patch::Text {
            before: "keep\r\nold\n",
            after: "keep\r\nnew\nand more\n",
        };
        for (pos, valid) in [
            ("R1", false),
            ("L2", true),
            ("R2", true),
            ("R3", true),
            ("L3", false),
            ("R4", false),
        ] {
            let line = Line::parse(&format!("file=12&line={pos}")).unwrap();
            assert_eq!(
                line.checked_prefix(slug, id, "source.rs", patch).is_some(),
                valid
            );
            assert!(
                line.checked_prefix(slug, id, "source.rs", commit::Patch::Binary)
                    .is_none()
            );
        }
        for bad in [
            "L",
            "0",
            "R0",
            "L-1",
            "R02",
            "l2",
            "R100001",
            "L+1",
            "R2&line=R2",
            "L1#L1",
            "R２",
            "Б1",
        ] {
            assert!(Line::parse(&format!("file=2&line={bad}")).is_none());
        }
    }
}
