// SPDX-License-Identifier: MIT
//! Server-rendered lists over a page selected by the repository reader.
//! Only cursor links preserve the current page. All links are ordinary GETs.
use std::collections::BTreeMap;

use crate::collab_view::{tr2, Number};
use crate::issue_projects::{Filters, Listing};
use crate::{comment_markdown, empty, escape, form_pct, hidden, icon, list, Locale};

#[derive(Clone, Copy)]
pub struct Search<'a> {
    pub q: &'a str,
    pub sort: &'a str,
    pub state: &'a str,
    pub counts: &'a BTreeMap<String, u32>,
    pub state_q: &'a BTreeMap<String, String>,
    pub mine_q: Option<&'a str>,
    pub mine: bool,
    pub review_q: &'a [(&'static str, String, bool)],
    pub has_previous: bool,
    pub prev_before: Option<Number>,
    pub comment_hits: &'a BTreeMap<u32, (u32, String, String)>,
    pub comment_marks: &'a BTreeMap<u32, std::ops::Range<usize>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    Issues,
    Pulls,
    Discussions,
}
use Section::*;

pub(crate) struct Results<'a> {
    pub section: Section,
    pub base: &'a str,
    pub category: Option<Number>,
    pub projects: Option<&'a Listing>,
    pub next: Option<u64>,
    pub extra: &'a str,
    pub rows: &'a str,
    pub empty: &'a str,
}

pub(crate) fn tasks(l: Locale, text: &str) -> String {
    let (done, total) = comment_markdown::task_progress(text);
    if total == 0 {
        return String::new();
    }
    let label = tr2(
        l,
        "wb.filter.tasks",
        ("{done}", &done.to_string()),
        ("{total}", &total.to_string()),
    );
    format!(
        r#"<span class="record-tasks" title="{label}"><progress max="{total}" value="{done}" aria-label="{label}"></progress><span aria-hidden="true">{done}/{total}</span></span>"#
    )
}

fn href(
    base: &str,
    q: &str,
    sort: &str,
    category: Option<Number>,
    before: Option<u64>,
    filters: Option<&Filters>,
) -> String {
    let mut args = Vec::new();
    if let Some(cat) = category {
        args.push(format!("category={cat}"));
    }
    if !q.is_empty() {
        args.push(format!("q={}", form_pct(q)));
    }
    if sort != "newest" {
        args.push(format!("sort={}", form_pct(sort)));
    }
    if let Some(n) = before {
        args.push(format!("before={n}"));
    }
    if let Some(filters) = filters {
        if let Some(label) = filters.label {
            args.push(format!("label={label}"));
        }
        if !filters.assignee.is_empty() {
            args.push(format!("assignee={}", form_pct(&filters.assignee)));
        }
    }
    if args.is_empty() {
        escape(base)
    } else {
        escape(&format!("{base}?{}", args.join("&")))
    }
}
pub(crate) fn project_url(base: &str, q: &str, sort: &str, filters: &Filters) -> String {
    href(base, q, sort, None, None, Some(filters))
}

impl Results<'_> {
    fn filters(&self) -> Option<&Filters> {
        self.projects.map(|project| &project.filters)
    }
}

fn current(selected: bool) -> &'static str {
    if selected {
        r#" aria-current="page""#
    } else {
        ""
    }
}

impl Section {
    pub(crate) fn target(self, base: &str, n: u32) -> (String, String) {
        let prefix = match self {
            Issues => "issue-comment",
            Pulls => "pull-comment",
            Discussions => "discussion-reply",
        };
        let id = format!("{prefix}-{n}");
        let after = if n > 20 {
            format!("?after={}", n - 1)
        } else {
            String::new()
        };
        let url = escape(&format!("{base}{after}#{id}"));
        (id, url)
    }

    pub(crate) fn comment_link(self, l: Locale, base: &str, n: Number) -> (String, String) {
        let (id, url) = self.target(base, n.get());
        let label = l.named("wb.filter.comment", "{number}", &n.to_string());
        (
            format!(r#" id="{id}" tabindex="-1""#),
            format!(
                r#"<a class="record-meta comment-link" href="{url}" title="{label}" aria-label="{label}">#{n}</a>"#
            ),
        )
    }

    pub(crate) fn earlier(self, l: Locale, base: &str, first: Option<Number>) -> String {
        let Some(n) = first.filter(|v| v.get() > 1).map(|v| v.get()) else {
            return String::new();
        };
        let id = match self {
            Issues => "issue-comments-title",
            Pulls => "pull-comments-title",
            Discussions => "discussion-replies-title",
        };
        let after = if n > 21 {
            format!("?after={}", n - 21)
        } else {
            String::new()
        };
        let url = escape(&format!("{base}{after}#{id}"));
        let caption = l.tr(if self == Discussions {
            "wb.filter.earlier_replies"
        } else {
            "wb.filter.earlier"
        });
        format!(
            r#"<a class="earlier-comments" href="{url}">{}{caption}</a>"#,
            icon("back")
        )
    }

    fn states(self) -> &'static [&'static str] {
        match self {
            Issues => &["all", "open", "closed"],
            Pulls => &["all", "open", "draft", "merged", "closed"],
            Discussions => &["all", "answered", "unanswered", "locked"],
        }
    }

    fn tips(self, l: Locale) -> String {
        let states = self.states()[1..]
            .iter()
            .map(|s| format!("is:{s}"))
            .collect::<Vec<_>>()
            .join(" · ");
        let mut examples = vec![
            ("wb.filter.number", "#42"),
            ("wb.filter.author", "author:@me"),
            ("wb.filter.scope", "in:title · in:body · in:comments"),
            ("wb.filter.commenter", "commenter:@me"),
            ("wb.filter.amount", "comments:0 · comments:>=3"),
            ("wb.filter.exclude", "-author:@me · -commenter:alex"),
        ];
        if self == Discussions {
            examples.push(("wb.filter.qa", "is:answered · is:unanswered"));
            examples.push(("wb.filter.status", "is:locked"));
        } else {
            examples.push(("wb.filter.status", &states));
        }
        if self == Pulls {
            examples.push(("wb.filter.branch", "base:main head:fix"));
            examples.push((
                "wb.filter.reviewed_by",
                "reviewed-by:@me · -reviewed-by:alex",
            ));
            examples.push((
                "pull.request_pending",
                "review-requested:@me · -review-requested:alex",
            ));
            examples.push((
                "wb.filter.review_status",
                "review:approved · review:changes_requested · review:commented · review:none",
            ));
        }
        let hint = examples
            .iter()
            .map(|(key, value)| {
                format!(
                    "<div><dt>{}</dt><dd><code>{}</code></dd></div>",
                    l.tr(key),
                    escape(value)
                )
            })
            .collect::<String>();
        let label = l.tr("wb.filter.tips");
        format!(
            r#"<details class="record-tips" name="record-menu"><summary class="button button-neutral" aria-label="{label}">{}<span>{label}</span></summary><div class="record-popover"><p>{}</p><dl>{hint}</dl><small>{}</small></div></details>"#,
            icon("info"),
            l.tr("wb.filter.terms"),
            l.tr("wb.filter.limit")
        )
    }
}

impl Search<'_> {
    pub(crate) fn hit(&self, l: Locale, section: Section, base: &str, number: u32) -> String {
        let Some((n, author, text)) = self.comment_hits.get(&number) else {
            return String::new();
        };
        let (_, url) = section.target(base, *n);
        let snippet = self
            .comment_marks
            .get(&number)
            .and_then(|range| {
                let matched = text.get(range.clone())?;
                if matched.is_empty() {
                    return None;
                }
                Some(format!(
                    "{}<mark>{}</mark>{}",
                    escape(&text[..range.start]),
                    escape(matched),
                    escape(&text[range.end..])
                ))
            })
            .unwrap_or_else(|| escape(text));
        let label = l.named(
            if section == Discussions {
                "wb.filter.reply"
            } else {
                "wb.filter.comment"
            },
            "{number}",
            &n.to_string(),
        );
        format!(
            r#"<a class="record-hit" href="{url}"><span>{}{label} <bdi>{}</bdi></span><bdi dir="auto">{}</bdi></a>"#,
            icon("comment"),
            escape(author),
            snippet
        )
    }
    pub(crate) fn category_link(&self, base: &str, category: Option<Number>) -> String {
        href(base, self.q, self.sort, category, None, None)
    }

    fn tools(&self, l: Locale, p: &Results<'_>) -> String {
        let mut fields = p
            .category
            .map_or_else(String::new, |v| hidden("category", &v.to_string()));
        if self.sort != "newest" {
            fields.push_str(&hidden("sort", self.sort));
        }
        let mine = self.mine_q.map_or_else(String::new, |q| {
            let url = href(p.base, q, self.sort, p.category, None, p.filters());
            format!(
                r#"<a class="button button-neutral record-mine" href="{url}"{}>{}{}</a>"#,
                current(self.mine),
                icon("account"),
                l.tr("wb.filter.mine")
            )
        });
        let reset = if !self.q.is_empty()
            || self.sort != "newest"
            || self.has_previous
            || p.filters().is_some_and(Filters::active)
        {
            let name = l.tr("wb.filter.reset");
            format!(
                r#"<a class="record-reset" href="{}" aria-label="{name}" title="{name}">{}</a>"#,
                href(p.base, "", "newest", p.category, None, None),
                icon("close")
            )
        } else {
            String::new()
        };
        let label = l.tr(match p.section {
            Issues => "wb.filter.search_issues",
            Pulls => "wb.filter.search_pulls",
            Discussions => "wb.filter.search_discussions",
        });
        let projects = p.projects.map_or_else(String::new, |view| view.controls(l));
        format!(
            r#"<div class="record-tools">
          <form class="record-query" action="{}" method="get" role="search" aria-label="{label}">
            {fields}<div class="record-field">{}<input type="search" name="q" dir="auto"
              maxlength="512" autocomplete="off" spellcheck="false" aria-label="{label}" placeholder="{}" value="{}">{reset}</div>
            <button class="button button-neutral" type="submit">{}<span>{}</span></button>
            {projects}
          </form>{mine}{}
        </div>"#,
            escape(p.base),
            icon("search"),
            l.tr("wb.filter.query"),
            escape(self.q),
            icon("search"),
            l.tr("wb.filter.find"),
            p.section.tips(l)
        )
    }

    fn review_filter(&self, l: Locale, p: &Results<'_>) -> String {
        if p.section != Pulls || self.review_q.is_empty() {
            return String::new();
        }
        let mut choices = String::new();
        let mut active = false;
        for (key, q, selected) in self.review_q {
            let caption = match *key {
                "all" => "wb.filter.review_all",
                "none" => "wb.filter.review_none",
                "approved" => "pull.verdict_approved",
                "changes_requested" => "pull.verdict_changes",
                "commented" => "pull.verdict_commented",
                "me" => "wb.filter.review_me",
                "requested" => "wb.filter.review_requested",
                _ => continue,
            };
            active |= *selected && *key != "all";
            let url = href(p.base, q, self.sort, None, None, None);
            choices.push_str(&format!(
                r#"<a href="{url}" data-review="{key}"{}>{}{}</a>"#,
                current(*selected),
                icon("check"),
                l.tr(caption)
            ));
        }
        let label = l.tr("wb.filter.review_open");
        format!(
            r#"<details class="record-review" name="record-menu" data-active="{active}"><summary aria-label="{label}">{}<span>{label}</span>{}</summary><nav class="record-popover" aria-label="{label}">{choices}</nav></details>"#,
            icon("review"),
            icon("down")
        )
    }

    fn bar(&self, l: Locale, p: &Results<'_>) -> String {
        let mut states = String::new();
        for &state in p.section.states() {
            let Some(q) = self.state_q.get(state) else {
                continue;
            };
            let url = href(p.base, q, self.sort, p.category, None, p.filters());
            let count = self.counts.get(state).copied().unwrap_or(0);
            let label=if state=="draft"{
                crate::workspace::bilingual(l,"Черновики","Drafts").to_owned()
            }else{l.tr(&format!("wb.filter.{state}"))};
            states.push_str(&format!(r#"<a href="{url}" data-state="{state}"{}>{label}<span class="record-count">{count}</span></a>"#,current(self.state==state)));
        }
        let topics = p.section == Discussions;
        let orders = [
            ("newest", "wb.filter.newest"),
            ("oldest", "wb.filter.oldest"),
            (
                "comments",
                if topics {
                    "wb.filter.more_replies"
                } else {
                    "wb.filter.comments"
                },
            ),
            (
                "fewest",
                if topics {
                    "wb.filter.fewer_replies"
                } else {
                    "wb.filter.fewest"
                },
            ),
        ];
        let mut options = String::new();
        let mut caption = l.tr(orders[0].1);
        for (sort, key) in orders {
            let url = href(p.base, self.q, sort, p.category, None, p.filters());
            if sort == self.sort {
                caption = l.tr(key);
            }
            options.push_str(&format!(
                r#"<a href="{url}" data-sort="{sort}"{}>{}{}</a>"#,
                current(sort == self.sort),
                icon("done"),
                l.tr(key)
            ));
        }
        let label = l.tr("wb.filter.sort");
        let reviews = self.review_filter(l, p);
        format!(
            r#"<div class="record-bar">
          <nav class="record-states" aria-label="{}">{states}</nav>{reviews}
          <details class="record-sort" name="record-menu"><summary title="{caption}"><span class="sr-only">{label} </span><span class="record-order">{caption}</span>{}</summary>
            <nav class="record-popover" aria-label="{label}">{options}</nav></details>
        </div>"#,
            l.tr("wb.filter.page"),
            icon("down")
        )
    }

    fn pages(&self, l: Locale, p: &Results<'_>) -> String {
        let mut links = String::new();
        if self.has_previous {
            let url = href(
                p.base,
                self.q,
                self.sort,
                p.category,
                self.prev_before.map(|v| u64::from(v.get())),
                p.filters(),
            );
            links.push_str(&format!(
                r#"<a rel="prev" href="{url}">{}{}</a>"#,
                icon("back"),
                l.tr("wb.filter.previous")
            ));
        }
        if let Some(n) = p.next {
            let url = href(p.base, self.q, self.sort, p.category, Some(n), p.filters());
            links.push_str(&format!(
                r#"<a rel="next" href="{url}">{}{}</a>"#,
                l.tr("wb.filter.next"),
                icon("arrow")
            ));
        }
        if links.is_empty() {
            return links;
        }
        format!(
            r#"<nav class="pull-pager record-pages" aria-label="{}">{links}</nav>"#,
            l.tr("wb.filter.navigation")
        )
    }

    pub(crate) fn render(&self, l: Locale, p: Results<'_>) -> String {
        let (id, heading) = match p.section {
            Issues => ("issues-title", "issue.list.heading"),
            Pulls => ("pulls-title", "pull.list"),
            Discussions => ("discussion-list-title", "discussion.list.topics"),
        };
        let content = if !p.rows.is_empty() {
            list("pull-list", p.rows)
        } else if !self.q.is_empty() || self.has_previous {
            empty(l, "search", "wb.filter.none", "wb.filter.none_hint")
        } else {
            p.empty.to_string()
        };
        format!(
            r#"{}<section class="panel wb-list-frame record-list" aria-labelledby="{id}"><div class="sr-only"><h2 id="{id}">{}</h2></div>{}{}{content}{}</section>"#,
            self.tools(l, &p),
            l.tr(heading),
            p.extra,
            self.bar(l, &p),
            self.pages(l, &p)
        )
    }
}
