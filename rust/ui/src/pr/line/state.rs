// SPDX-License-Identifier: MIT
//! A transition is an append-only, readable PR reply. Both user-facing
//! writers reserve the first line for these records. This is shared review
//! state, never authority to approve, merge, or modify a branch.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThreadAction {
    Resolve,
    Reopen,
}

impl ThreadAction {
    pub(super) fn value(self) -> &'static str {
        match self {
            Self::Resolve => "resolve",
            Self::Reopen => "reopen",
        }
    }

    fn fallback(self) -> &'static str {
        match self {
            Self::Resolve => "Conversation resolved.",
            Self::Reopen => "Conversation reopened.",
        }
    }
}

/// prefix is the line link computed by the server against the reviewed Git pair.
pub fn thread_event(prefix: &str, action: ThreadAction, after: u32) -> String {
    format!(
        "<!-- rv-thread:v1 {} after={after} -->\n{prefix}{}",
        action.value(),
        action.fallback()
    )
}

/// User-supplied PR replies may quote events, but cannot create one.
pub fn reserved_reply(text: &str) -> bool {
    text.starts_with("<!-- rv-thread:")
}

pub(super) fn event(text: &str) -> Option<(ThreadAction, u32, &str)> {
    let (header, note) = text
        .strip_prefix("<!-- rv-thread:v1 ")?
        .split_once(" -->\n")?;
    let (name, value) = header.split_once(" after=")?;
    let action = match name {
        "resolve" => ThreadAction::Resolve,
        "reopen" => ThreadAction::Reopen,
        _ => return None,
    };
    let after: u32 = value.parse().ok()?;
    if !(1..=i32::MAX as u32).contains(&after) || after.to_string() != value {
        return None;
    }
    let (_, body) = note.split_once("\n\n")?;
    (body == action.fallback()).then_some((action, after, note))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadState<'a> {
    pub starter: &'a str,
    pub last: u32,
    pub resolved: bool,
    pub last_author: &'a str,
    pub last_action: Option<(ThreadAction, u32)>,
}

pub(super) enum Entry<'a> {
    Message { body: &'a str, reopened: bool },
    Action(ThreadAction),
}

#[derive(Default)]
pub(super) struct Threads<'a> {
    pub by_line: BTreeMap<Line, (ThreadState<'a>, usize)>,
    pub subjects: BTreeMap<Line, &'a str>,
    pub reopened: BTreeSet<u32>,
    pub selected: Vec<(Comment<'a>, Entry<'a>)>,
}

/// Replay ordered comments once. An action can only extend an existing
/// conversation on this side of this file at this revision. A fresh message
/// always makes a resolved conversation visible in the open list again.
pub(super) fn collect<'a>(
    reviewed: &str,
    comments: &[Comment<'a>],
    selected: Option<Line>,
) -> Threads<'a> {
    let mut result = Threads::default();
    for &comment in comments.iter().take(128) {
        let action = event(comment.body);
        let note = action.map_or(comment.body, |(_, _, note)| note);
        let Some((line, _, body)) = reference(reviewed, note) else {
            continue;
        };
        let number = comment.number.get();
        let previous = result.by_line.get(&line).copied();
        if previous.is_some_and(|(s, _)| s.last >= number) {
            continue;
        }
        let mut state = ThreadState {
            starter: previous.map_or(comment.author, |(s, _)| s.starter),
            last: number,
            resolved: false,
            last_author: comment.author,
            last_action: None,
        };
        let (entry, count) = if let Some((action, after, _)) = action {
            let Some((prior, count)) = previous else {
                continue;
            };
            let resolved = action == ThreadAction::Resolve;
            if prior.last != after || prior.resolved == resolved {
                continue;
            }
            state.resolved = resolved;
            state.last_action = Some((action, after));
            (Entry::Action(action), count)
        } else {
            let reopened = previous.is_some_and(|(s, _)| s.resolved);
            if reopened {
                result.reopened.insert(number);
            }
            result.subjects.entry(line).or_insert(body);
            let count = previous.map_or(1, |(_, count)| count + 1);
            (Entry::Message { body, reopened }, count)
        };
        result.by_line.insert(line, (state, count));
        if selected == Some(line) {
            result.selected.push((comment, entry));
        }
    }
    result
}

/// Used by the writer inside its transaction as well as by the files view.
/// The caller supplies the complete ordered reply history for this pull.
pub fn thread_state<'a>(
    slug: Slug<'_>,
    id: NonZeroU64,
    line: Line,
    revision: Option<u32>,
    comments: &[Comment<'a>],
) -> Option<ThreadState<'a>> {
    let reviewed = review_url(&link(slug, id), revision);
    collect(&reviewed, comments, None)
        .by_line
        .get(&line)
        .map(|t| t.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note<'a>(n: u32, name: &'a str, body: &'a str) -> Comment<'a> {
        Comment {
            number: n.try_into().unwrap(),
            author: name,
            created: 0,
            body,
        }
    }

    #[test]
    fn only_a_current_transition_on_this_revision_and_side_changes_state() {
        let line = Line::parse("file=1&line=R7").unwrap();
        let left = Line::parse("file=1&line=L7").unwrap();
        let base = "/r/test/pulls/9";
        let revised = review_url(base, Some(2));
        let prefix = line.prefix(&revised, "src/а.rs");
        let open = format!("{prefix}Explain the new value");
        let second = format!("{prefix}Why not keep the old one?");
        let obsolete = thread_event(&prefix, ThreadAction::Resolve, 2);
        let resolve = thread_event(&prefix, ThreadAction::Resolve, 4);
        let repeated = thread_event(&prefix, ThreadAction::Resolve, 7);
        let opposite = thread_event(&left.prefix(&revised, "src/а.rs"), ThreadAction::Resolve, 4);
        let original = line.prefix(base, "src/а.rs") + "Original comparison";
        let messages = [
            note(1, "original", &original),
            note(2, "reader", &open),
            note(3, "author", "Independent reply"),
            note(4, "author", &second),
            note(5, "writer", &obsolete),
            note(6, "writer", &opposite),
            note(7, "writer", &resolve),
            note(8, "writer", &repeated),
            note(9, "later", &open),
        ];
        let first = collect(&revised, &messages[..6], Some(line));
        assert_eq!(first.by_line.len(), 1);
        assert!(!first.by_line[&line].0.resolved);
        assert_eq!(first.by_line[&line].0.last, 4);
        let closed = collect(&revised, &messages[..8], Some(line));
        assert_eq!(closed.by_line[&line].1, 2);
        assert_eq!(closed.selected.len(), 3);
        assert_eq!(closed.subjects[&line], "Explain the new value");
        assert_eq!(
            closed.by_line[&line].0,
            ThreadState {
                starter: "reader",
                last: 7,
                resolved: true,
                last_author: "writer",
                last_action: Some((ThreadAction::Resolve, 4)),
            }
        );
        let after = collect(&revised, &messages, Some(line));
        assert_eq!(after.reopened, BTreeSet::from([9]));
        assert_eq!(after.by_line[&line].0.last, 9);
        assert_eq!(after.by_line[&line].0.starter, "reader");
        assert_eq!(after.by_line[&line].0.last_action, None);
        assert!(!after.by_line[&line].0.resolved);
        assert_eq!(after.by_line[&line].1, 3);
        let slug = Slug::from_catalog("test").unwrap();
        let id = NonZeroU64::new(9).unwrap();
        let original = thread_state(slug, id, line, None, &messages).unwrap();
        assert_eq!(original.starter, "original");
        assert_eq!(original.last, 1);
        assert!(thread_state(slug, id, line, Some(1), &messages).is_none());
        assert!(thread_state(slug, id, left, Some(2), &messages).is_none());
        let summary = ThreadOverview::new(slug, id, 2, &messages[..8]).render(Locale::En, base);
        assert!(summary.contains("1 of 2 open"));
        assert!(summary.contains(
            r#"class="pr-thread-jump" href="/r/test/pulls/9/files?file=1&amp;line=R7#R7""#
        ));
        let old = ThreadOverview::new(slug, id, 1, &messages).render(Locale::Ru, base);
        assert!(old.contains("Открыто 1 из 1"));
        assert!(!old.contains("/revisions/2"));
    }

    #[test]
    fn plain_text_and_embedded_examples_never_resolve_a_conversation() {
        let base = "/r/demo/pulls/2";
        let line = Line::parse("file=256&line=L100000").unwrap();
        let prefix = line.prefix(base, "file.txt");
        let body = format!("{prefix}Conversation resolved.");
        let mark = thread_event(&prefix, ThreadAction::Resolve, 1);
        assert_eq!(
            event(&mark),
            Some((ThreadAction::Resolve, 1, body.as_str()))
        );
        for invalid in [
            mark.replace("v1", "v2"),
            mark.replace("after=1", "after=01"),
            mark.replace("after=1", "after=0"),
            mark.replace("after=1", "after=2147483648"),
            mark.replace("after=1", "after=+1"),
            mark.replace("Conversation resolved.", "Conversation reopened."),
            format!("\n{mark}"),
            format!("{mark}\n"),
            format!("{prefix}{mark}"),
        ] {
            assert!(event(&invalid).is_none());
            let notes = [note(1, "reviewer", &body), note(2, "demo", &invalid)];
            let thread = collect(base, &notes, Some(line));
            assert!(!thread.by_line[&line].0.resolved);
        }
        assert!(
            collect(base, &[note(2, "demo", &mark)], None)
                .by_line
                .is_empty()
        );
    }

    #[test]
    fn last_reply_of_a_full_review_counts_and_action_history_stays_bounded() {
        let base = "/r/demo/pulls/2";
        let line = Line::parse("file=1&line=R2").unwrap();
        let prefix = line.prefix(base, "file.txt");
        let first = format!("{prefix}Review");
        let closing = thread_event(&prefix, ThreadAction::Resolve, 1);
        let reopening = thread_event(&prefix, ThreadAction::Reopen, 128);
        let mut notes = vec![note(1, "viewer", &first)];
        notes.extend((2..128).map(|n| note(n, "other", "Other feedback")));
        notes.push(note(128, "writer", &closing));
        notes.push(note(129, "writer", &reopening));
        let selected = collect(base, &notes, Some(line));
        assert!(selected.by_line[&line].0.resolved);
        assert_eq!(selected.by_line[&line].1, 1);
        assert_eq!(selected.selected.len(), 2);
    }
}
