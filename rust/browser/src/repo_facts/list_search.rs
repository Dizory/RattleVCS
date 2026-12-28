// SPDX-License-Identifier: MIT
//! Literal, bounded search over the current repository snapshot.
use super::{
    Db, Issue, PAGE, Pull, SQLITE_DONE, SQLITE_ROW, Statement, Topic, Val, num, parse_number,
    sqlite3_step, take, text,
};
use rv_ui::{collab_view::Number, discussion, issue, pr};
use std::{borrow::Cow, collections::BTreeMap};

pub(super) const QUERY_BYTES: usize = 512;
const QUERY_TOKENS: usize = 24;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    q: String,
    order: Order,
}

impl Query {
    pub(super) fn new(q: String, sort: &str) -> Option<Self> {
        if q.len() > QUERY_BYTES || q.chars().any(char::is_control) {
            return None;
        }
        let q = q.trim_matches(' ').to_owned();
        tokens(&q)?;
        Some(Self {
            q,
            order: Order::parse(sort)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Order {
    #[default]
    Newest,
    Oldest,
    Comments,
    Fewest,
}

impl Order {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "" | "newest" => Self::Newest,
            "oldest" => Self::Oldest,
            "comments" => Self::Comments,
            "fewest" => Self::Fewest,
            _ => return None,
        })
    }

    fn text(self) -> &'static str {
        match self {
            Self::Newest => "newest",
            Self::Oldest => "oldest",
            Self::Comments => "comments",
            Self::Fewest => "fewest",
        }
    }
}

pub type CommentHit = (u32, String, String);

#[derive(Debug)]
pub struct ListSearch {
    pub q: String,
    pub sort: String,
    pub state: String,
    pub counts: BTreeMap<String, u32>,
    pub state_q: BTreeMap<String, String>,
    pub mine_q: Option<String>,
    pub mine: bool,
    pub has_previous: bool,
    pub prev_before: Option<Number>,
    pub comment_hits: BTreeMap<u32, CommentHit>,
    pub comment_marks: BTreeMap<u32, std::ops::Range<usize>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Issue,
    Pull,
    Discussion,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    All,
    Open,
    Closed,
    Merged,
    Answered,
    Unanswered,
    Locked,
}

impl Status {
    fn supported(kind: Kind) -> &'static [Self] {
        use Status::*;
        match kind {
            Kind::Issue => &[All, Open, Closed],
            Kind::Pull => &[All, Open, Closed, Merged],
            Kind::Discussion => &[All, Answered, Unanswered, Locked],
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Merged => "merged",
            Self::Answered => "answered",
            Self::Unanswered => "unanswered",
            Self::Locked => "locked",
        }
    }
}

struct Token<'a> {
    raw: &'a str,
    value: Cow<'a, str>,
}

// Only the ASCII space separates terms. Matched quotes preserve the literal
// phrase and prevent it from being interpreted as an operator.
fn tokens(q: &str) -> Option<Vec<Token<'_>>> {
    let mut out = Vec::new();
    let mut rest = q.trim_start_matches(' ');
    while !rest.is_empty() {
        if out.len() == QUERY_TOKENS {
            return None;
        }
        let mut joined = None;
        let mut unquoted_start = 0;
        let mut end = 0;
        let bytes = rest.as_bytes();
        while end < bytes.len() && bytes[end] != b' ' {
            if bytes[end] == b'"' {
                if let Some(close) = bytes[end + 1..].iter().position(|&b| b == b'"') {
                    let close = end + 1 + close;
                    let value = joined.get_or_insert_with(String::new);
                    value.push_str(&rest[unquoted_start..end]);
                    value.push_str(&rest[end + 1..close]);
                    end = close + 1;
                    unquoted_start = end;
                    continue;
                }
            }
            end += 1;
        }
        let raw = &rest[..end];
        let value = match joined {
            Some(mut value) => {
                value.push_str(&rest[unquoted_start..end]);
                Cow::Owned(value)
            }
            None => Cow::Borrowed(raw),
        };
        out.push(Token { raw, value });
        rest = rest[end..].trim_start_matches(' ');
    }
    Some(out)
}

enum Term<'a> {
    Text(String),
    Number(Number),
    Author(&'a str),
    Status(Status),
    Head(&'a str),
    Base(&'a str),
    Field(Field),
    Commenter(&'a str),
    Comments(Count),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    All,
    Title,
    Body,
    Comments,
}

impl Field {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "title" => Self::Title,
            "body" => Self::Body,
            "comments" => Self::Comments,
            _ => return None,
        })
    }
}

enum Count {
    Equal(u32),
    Greater(u32),
    AtLeast(u32),
    Less(u32),
    AtMost(u32),
}

impl Count {
    fn parse(value: &str) -> Option<Self> {
        let (make, digits): (fn(u32) -> Self, _) = if let Some(n) = value.strip_prefix(">=") {
            (Self::AtLeast, n)
        } else if let Some(n) = value.strip_prefix("<=") {
            (Self::AtMost, n)
        } else if let Some(n) = value.strip_prefix('>') {
            (Self::Greater, n)
        } else if let Some(n) = value.strip_prefix('<') {
            (Self::Less, n)
        } else {
            (Self::Equal, value)
        };
        if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let count = digits.parse::<u32>().ok()?;
        (count <= i32::MAX as u32).then(|| make(count))
    }

    fn matches(&self, count: u32) -> bool {
        match *self {
            Self::Equal(n) => count == n,
            Self::Greater(n) => count > n,
            Self::AtLeast(n) => count >= n,
            Self::Less(n) => count < n,
            Self::AtMost(n) => count <= n,
        }
    }
}

fn username(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() <= 32
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl<'a> Term<'a> {
    fn parse(value: Cow<'a, str>, kind: Kind) -> Self {
        if let Cow::Borrowed(word) = value {
            if let Some(n) = word.strip_prefix('#').and_then(parse_number) {
                return Self::Number(n);
            }
            if let Some((key, arg)) = word.split_once(':') {
                match key {
                    "author" if arg == "@me" || username(arg) => return Self::Author(arg),
                    "in" => {
                        if let Some(field) = Field::parse(arg) {
                            return Self::Field(field);
                        }
                    }
                    "commenter" if arg == "@me" || username(arg) => return Self::Commenter(arg),
                    "comments" => {
                        if let Some(count) = Count::parse(arg) {
                            return Self::Comments(count);
                        }
                    }
                    "is" => {
                        if let Some(&state) = Status::supported(kind)
                            .iter()
                            .find(|&&state| state != Status::All && state.text() == arg)
                        {
                            return Self::Status(state);
                        }
                    }
                    "head" | "base"
                        if kind == Kind::Pull && rv_git::valid_branch(arg.as_bytes()) =>
                    {
                        return if key == "head" {
                            Self::Head(arg)
                        } else {
                            Self::Base(arg)
                        };
                    }
                    _ => {}
                }
            }
        }
        Self::Text(value.to_lowercase())
    }
}

struct Filter<'a> {
    terms: Vec<(&'a str, Term<'a>)>,
    state: Status,
    author: Option<&'a str>,
    field: Field,
    commenter: Option<&'a str>,
}

impl<'a> Filter<'a> {
    fn new(q: &'a str, kind: Kind) -> Option<Self> {
        let terms: Vec<_> = tokens(q)?
            .into_iter()
            .map(|token| (token.raw, Term::parse(token.value, kind)))
            .collect();
        let state = terms
            .iter()
            .rev()
            .find_map(|(_, term)| match term {
                Term::Status(state) => Some(*state),
                _ => None,
            })
            .unwrap_or(Status::All);
        let author = terms.iter().rev().find_map(|(_, term)| match term {
            Term::Author(name) => Some(*name),
            _ => None,
        });
        let field = terms
            .iter()
            .rev()
            .find_map(|(_, term)| match term {
                Term::Field(field) => Some(*field),
                _ => None,
            })
            .unwrap_or(Field::All);
        let commenter = terms.iter().rev().find_map(|(_, term)| match term {
            Term::Commenter(name) => Some(*name),
            _ => None,
        });
        Some(Self {
            terms,
            state,
            author,
            field,
            commenter,
        })
    }

    fn words(&self) -> impl Iterator<Item = &str> {
        self.terms.iter().filter_map(|(_, term)| match term {
            Term::Text(word) => Some(word.as_str()),
            _ => None,
        })
    }

    fn needs_comments(&self) -> bool {
        self.field == Field::Comments || self.commenter.is_some()
    }

    fn matches(&self, row: &Row<'_>, actor: &str) -> bool {
        let author = self
            .author
            .map(|name| if name == "@me" { actor } else { name });
        if author.is_some_and(|want| !row.author.eq_ignore_ascii_case(want)) {
            return false;
        }
        if !self.terms.iter().all(|(_, term)| match term {
            Term::Number(n) => row.id == *n,
            Term::Head(want) => row.head == Some(*want),
            Term::Base(want) => row.base == Some(*want),
            Term::Comments(count) => count.matches(row.count),
            _ => true,
        }) {
            return false;
        }
        if self.field == Field::Comments || self.words().next().is_none() {
            return true;
        }
        let title =
            matches!(self.field, Field::Title | Field::All).then(|| row.title.to_lowercase());
        let body = matches!(self.field, Field::Body | Field::All).then(|| row.body.to_lowercase());
        self.words().all(|word| {
            title.as_ref().is_some_and(|text| text.contains(word))
                || body.as_ref().is_some_and(|text| text.contains(word))
        })
    }

    fn rewrite(&self, drop: impl Fn(&Term<'_>) -> bool, add: Option<&str>) -> Option<String> {
        let kept: Vec<_> = self
            .terms
            .iter()
            .filter_map(|(raw, term)| (!drop(term)).then_some(*raw))
            .chain(add)
            .collect();
        if kept.len() > QUERY_TOKENS {
            return None;
        }
        let query = kept.join(" ");
        (query.len() <= QUERY_BYTES).then_some(query)
    }
}

pub(super) struct Row<'a> {
    id: Number,
    title: &'a str,
    body: &'a str,
    author: &'a str,
    count: u32,
    hidden: bool,
    states: [Option<Status>; 2],
    head: Option<&'a str>,
    base: Option<&'a str>,
}

pub(super) trait Item {
    const KIND: Kind;
    fn row(&self) -> Row<'_>;
}

impl Item for Issue {
    const KIND: Kind = Kind::Issue;

    fn row(&self) -> Row<'_> {
        Row {
            id: self.id,
            title: &self.title,
            body: &self.body,
            author: &self.author,
            count: self.count,
            hidden: false,
            head: None,
            base: None,
            states: [
                Some(match self.state {
                    issue::State::Open => Status::Open,
                    issue::State::Closed => Status::Closed,
                }),
                None,
            ],
        }
    }
}

impl Item for Pull {
    const KIND: Kind = Kind::Pull;

    fn row(&self) -> Row<'_> {
        Row {
            id: self.id,
            title: &self.title,
            body: &self.body,
            author: &self.author,
            count: self.count,
            hidden: false,
            head: Some(&self.source),
            base: Some(&self.target),
            states: [
                Some(match self.state {
                    pr::State::Open => Status::Open,
                    pr::State::Closed => Status::Closed,
                    pr::State::Merged => Status::Merged,
                }),
                None,
            ],
        }
    }
}

impl Item for Topic {
    const KIND: Kind = Kind::Discussion;

    fn row(&self) -> Row<'_> {
        let answer = match self.kind {
            discussion::Kind::Qa if self.accepted.is_some() => Some(Status::Answered),
            discussion::Kind::Qa => Some(Status::Unanswered),
            discussion::Kind::Discussion => None,
        };
        Row {
            id: self.id,
            title: &self.title,
            body: &self.body,
            author: &self.author,
            count: if self.hidden { 0 } else { self.count },
            hidden: self.hidden,
            head: None,
            base: None,
            states: [answer, self.locked.then_some(Status::Locked)],
        }
    }
}

pub(super) struct CommentRows<'a> {
    pub(super) db: &'a Db,
    pub(super) slug: &'a str,
}

impl CommentRows<'_> {
    fn first<T>(
        &self,
        kind: Kind,
        parent: Number,
        from: Number,
        mut choose: impl FnMut(Statement) -> Option<Option<T>>,
    ) -> Option<Option<T>> {
        if super::Instant::now() >= *self.db.1 {
            return None;
        }
        // The fixed limits mirror the stock caps on comments and replies.
        let sql: &[u8] = match kind {
            Kind::Issue => {
                b"SELECT number,author,body FROM main.issue_comments
                WHERE slug=?1 AND issue_number=?2 AND number>=?3 ORDER BY number LIMIT 128\0"
            }
            Kind::Pull => {
                b"SELECT number,author,body FROM main.pull_request_comments
                WHERE slug=?1 AND pr_number=?2 AND number>=?3 ORDER BY number LIMIT 128\0"
            }
            Kind::Discussion => {
                b"SELECT r.number,r.author,r.body FROM main.discussion_replies r
                JOIN main.discussion_topics t ON t.slug=r.slug AND t.number=r.topic_number
                WHERE r.slug=?1 AND r.topic_number=?2 AND t.hidden=0 AND r.hidden=0 AND r.number>=?3
                ORDER BY r.number LIMIT 256\0"
            }
        };
        let args = [
            Val::Text(self.slug),
            Val::Num(i64::from(parent.get())),
            Val::Num(i64::from(from.get())),
        ];
        let query = self.db.bound(sql, &args, true)?;
        let found = loop {
            match unsafe { sqlite3_step(query.0) } {
                SQLITE_DONE => break None,
                SQLITE_ROW => {
                    if let Some(row) = choose(query.0)? {
                        break Some(row);
                    }
                }
                _ => return None,
            }
        };
        query.finish()?;
        Some(found)
    }

    fn matching_number(
        &self,
        kind: Kind,
        parent: Number,
        filter: &Filter<'_>,
        actor: &str,
    ) -> Option<Option<Number>> {
        let commenter = filter
            .commenter
            .map(|name| if name == "@me" { actor } else { name });
        let with_words = filter.field == Field::Comments && filter.words().next().is_some();
        self.first(kind, parent, Number::MIN, |row| {
            if let Some(want) = commenter {
                if !text(row, 1, 64)?.eq_ignore_ascii_case(want) {
                    return Some(None);
                }
            }
            if with_words {
                let body = text(row, 2, 2048)?.to_lowercase();
                if !filter.words().all(|word| body.contains(word)) {
                    return Some(None);
                }
            }
            Some(Some(num(row, 0)?))
        })
    }

    fn hit(&self, kind: Kind, parent: Number, id: Number) -> Option<CommentHit> {
        self.first(kind, parent, id, |row| {
            // The same SQLite snapshot must still expose the exact match.
            if num(row, 0)? != id {
                return None;
            }
            let author = text(row, 1, 64)?;
            let body = text(row, 2, 2048)?;
            Some(Some((id.get(), author, body)))
        })?
    }
}

// Crop to the matching line in Unicode scalars, then return byte offsets in
// the original (case-preserving) excerpt. One lowercased scalar can expand.
fn excerpt(body: &str, word: &str) -> (String, std::ops::Range<usize>) {
    const WIDTH: usize = 160;
    let chars: Vec<char> = body.chars().collect();
    let mut begin = 0;
    let mut end = 0;
    if !word.is_empty() {
        let lower = body.to_lowercase();
        if let Some(at) = lower.find(word) {
            let at = lower[..at].chars().count();
            let source: Vec<usize> = chars
                .iter()
                .enumerate()
                .flat_map(|(i, c)| c.to_lowercase().map(move |_| i))
                .collect();
            begin = source[at];
            end = source[at + word.chars().count() - 1] + 1;
        }
    }
    let from = chars[..begin]
        .iter()
        .rposition(|&c| c == '\n')
        .map_or(0, |i| i + 1);
    let to = chars[begin..]
        .iter()
        .position(|&c| c == '\n')
        .map_or(chars.len(), |i| begin + i);
    let context = 48.min(WIDTH.saturating_sub(end - begin));
    let left = from.max(begin.saturating_sub(context).min(to.saturating_sub(WIDTH)));
    let right = to.min(left + WIDTH);
    let mut text = if left > 0 {
        String::from("…")
    } else {
        String::new()
    };
    text.extend(&chars[left..begin]);
    let start = text.len();
    let end = end.min(right);
    text.extend(&chars[begin..end]);
    let mark = start..text.len();
    text.extend(&chars[end..right]);
    if right < chars.len() {
        text.push('…');
    }
    (text, mark)
}

pub(super) fn select<T: Item>(
    items: Vec<T>,
    query: Query,
    before: Option<Number>,
    actor: &str,
    category_filter: bool,
    comments: CommentRows<'_>,
) -> Option<(Vec<T>, Option<Number>, ListSearch)> {
    let filter = Filter::new(&query.q, T::KIND)?;
    let searching = !query.q.is_empty() || category_filter;
    let states = Status::supported(T::KIND);
    let mut counts = states
        .iter()
        .map(|state| (state.text().to_owned(), 0u32))
        .collect::<BTreeMap<_, _>>();
    let mut matched = Vec::new();
    let needs_comments = filter.needs_comments();
    for item in items {
        let row = item.row();
        if (row.hidden && searching) || !filter.matches(&row, actor) {
            continue;
        }
        let comment = if needs_comments {
            if row.count == 0 {
                continue;
            }
            let Some(number) = comments.matching_number(T::KIND, row.id, &filter, actor)? else {
                continue;
            };
            Some(number)
        } else {
            None
        };
        *counts.get_mut(Status::All.text()).expect("all status") += 1;
        if !row.hidden {
            for state in row.states.into_iter().flatten() {
                *counts.get_mut(state.text()).expect("supported status") += 1;
            }
        }
        if filter.state == Status::All || row.states.contains(&Some(filter.state)) {
            matched.push((item, comment));
        }
    }

    matched.sort_unstable_by(|(a, _), (b, _)| {
        let (a, b) = (a.row(), b.row());
        match query.order {
            Order::Newest => b.id.cmp(&a.id),
            Order::Oldest => a.id.cmp(&b.id),
            Order::Comments => b.count.cmp(&a.count).then_with(|| b.id.cmp(&a.id)),
            Order::Fewest => a.count.cmp(&b.count).then_with(|| b.id.cmp(&a.id)),
        }
    });

    let offset = before.map_or(Some(0), |cursor| {
        if query.order == Order::Newest {
            Some(matched.partition_point(|(item, _)| item.row().id >= cursor))
        } else {
            matched
                .iter()
                .position(|(item, _)| item.row().id == cursor)
                .map(|pos| pos + 1)
        }
    });
    let has_previous = offset.is_none_or(|start| start > 0);
    let prev_before = offset
        .and_then(|start| start.checked_sub(PAGE + 1))
        .map(|i| matched[i].0.row().id);
    let start = offset.unwrap_or(matched.len());
    let mut rows: Vec<_> = matched.into_iter().skip(start).take(PAGE + 1).collect();
    let next = take(&mut rows, |(item, _)| item.row().id);
    let mut comment_hits = BTreeMap::new();
    let mut comment_marks = BTreeMap::new();
    let word = if filter.field == Field::Comments {
        filter.words().find(|word| !word.is_empty()).unwrap_or("")
    } else {
        ""
    };
    let mut page = Vec::with_capacity(rows.len());
    for (item, comment) in rows {
        if let Some(comment) = comment {
            let id = item.row().id;
            let (n, author, body) = comments.hit(T::KIND, id, comment)?;
            let (text, mark) = excerpt(&body, word);
            comment_hits.insert(id.get(), (n, author, text));
            comment_marks.insert(id.get(), mark);
        }
        page.push(item);
    }

    let state_q = states
        .iter()
        .filter_map(|&state| {
            let new = format!("is:{}", state.text());
            let add = (state != Status::All).then_some(new.as_str());
            filter
                .rewrite(|term| matches!(term, Term::Status(_)), add)
                .map(|q| (state.text().to_owned(), q))
        })
        .collect();
    let mine = filter.author == Some("@me");
    let mine_q = filter.rewrite(
        |term| matches!(term, Term::Author(_)),
        (!mine).then_some("author:@me"),
    );
    let state = filter.state.text().to_owned();
    let search = ListSearch {
        q: query.q,
        sort: query.order.text().to_owned(),
        state,
        counts,
        state_q,
        mine_q,
        mine,
        has_previous,
        prev_before,
        comment_hits,
        comment_marks,
    };
    Some((page, next, search))
}

#[cfg(test)]
mod tests;
