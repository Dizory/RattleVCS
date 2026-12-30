// SPDX-License-Identifier: MIT
//! Repository search presentation for an already authorized branch snapshot.
use crate::{
    Active, Chrome, Denial, Locale, RepoChrome, RepoTab,
    code::{self, Oid},
    csrf, document, empty, escape, form_pct, hidden, icon, shell,
    source::MAX_LINE_LINKS,
};
use std::fmt::Write as _;

const MAX_QUERY_CHARS: usize = 128;
const MAX_QUERY_BYTES: usize = 256;
const MAX_PATH_BYTES: usize = 4094;
const MAX_URI_BYTES: usize = 4096;
const MAX_TEXT_MIB: usize = 4;
const MAX_FILE_KIB: usize = 128;

#[derive(Clone, Copy)]
pub struct Search<'a> {
    pub repo: RepoChrome<'a>,
    pub branches: &'a [&'a str],
    pub branch: &'a str,
    pub tip: Option<Oid<'a>>,
    pub path: &'a str,
    pub query: &'a str,
    pub by_path: bool,
    pub stale: bool,
    pub results: Option<Results<'a>>,
}

#[derive(Clone, Copy)]
pub struct Results<'a> {
    pub hits: &'a [Hit<'a>],
    pub stop: Option<&'a str>,
    pub entries: usize,
    pub text_files: usize,
    pub binary: usize,
    pub lfs: usize,
    pub oversized: usize,
    pub path_encoding: usize,
}

#[derive(Clone, Copy)]
pub struct Hit<'a> {
    pub path: &'a str,
    pub line: Option<usize>,
    /// Text before, inside, and after the matching span.
    pub snippet: Option<(&'a str, &'a str, &'a str)>,
}

fn selected(yes: bool) -> &'static str {
    if yes { " selected" } else { "" }
}

fn branch_picker(l: Locale, s: Search<'_>, action: &str) -> String {
    if s.branches.is_empty() {
        return String::new();
    }
    let mut branches = s.branches.to_vec();
    branches.sort_unstable();
    let options: String = branches
        .into_iter()
        .map(|name| {
            let label = escape(name);
            let current = selected(name == s.branch);
            format!(r#"<option value="{label}"{current}>{label}</option>"#)
        })
        .collect();
    let path = if s.path.is_empty() {
        String::new()
    } else {
        hidden("path", s.path)
    };
    format!(
        r#"<form class="pr-create-form" id="repo-search-branch" action="{action}" method="get">
      {path}<label>{branch}<select name="branch">{options}</select></label>
      <button class="button button-neutral" type="submit">{pick}</button>
    </form>"#,
        branch = l.tr("search.branch"),
        pick = l.tr("search.pick_branch"),
    )
}

fn search_form(c: Chrome<'_>, s: Search<'_>, action: &str) -> String {
    let l = c.locale;
    let Some(tip) = s.tip else {
        return empty(l, "search", "search.empty", "search.empty_hint");
    };
    format!(
        r#"<form class="pr-create-form" id="repo-search-form" method="post" action="{action}">
      {csrf}{branch}{pin}
      <label class="pr-wide">{query_label}<input name="query" value="{query}" maxlength="{MAX_QUERY_CHARS}"
        required autocomplete="off" spellcheck="false" aria-describedby="repo-search-literal">
        <small id="repo-search-literal">{literal}</small>
      </label>
      <label>{where_label}<select name="mode">
        <option value="content"{content_selected}>{content_label}</option>
        <option value="path"{path_selected}>{path_label}</option>
      </select></label>
      <label>{folder}<input name="path" maxlength="{MAX_PATH_BYTES}" value="{path}"
        autocomplete="off" spellcheck="false" placeholder="{whole}"></label>
      <button class="button button-primary" type="submit">{icon}{submit}</button>
    </form>"#,
        csrf = csrf(c.session.csrf),
        branch = hidden("branch", s.branch),
        pin = hidden("expected_tip", tip.as_str()),
        query_label = l.tr("search.query"),
        query = escape(s.query),
        literal = l.named("search.literal", "{bytes}", &MAX_QUERY_BYTES.to_string()),
        where_label = l.tr("search.where"),
        content_selected = selected(!s.by_path),
        content_label = l.tr("search.content"),
        path_selected = selected(s.by_path),
        path_label = l.tr("search.path"),
        folder = l.tr("search.folder"),
        path = escape(s.path),
        whole = l.tr("search.whole"),
        icon = icon("search"),
        submit = l.tr("search.submit"),
    )
}

fn summary(l: Locale, result: Results<'_>, by_path: bool) -> String {
    let mut html = String::from(r#"<div class="pull-description">"#);
    if let Some(stop) = result.stop {
        let reason = l.tr(match stop {
            "entries" => "search.stop_entries",
            "objects" => "search.stop_objects",
            "read-bytes" => "search.stop_read",
            "text-bytes" => "search.stop_text",
            "time" => "search.stop_time",
            "results" => "search.stop_results",
            "output" => "search.stop_output",
            _ => "search.stop_default",
        });
        let incomplete = l.tr("search.incomplete");
        let refine = l.tr("search.refine");
        let _ = write!(
            html,
            r#"<p id="repo-search-incomplete"><strong>{incomplete}</strong> {reason}. {refine}</p>"#
        );
    }
    let skipped: Vec<_> = [
        (result.binary, "search.skip_binary"),
        (result.lfs, "search.skip_lfs"),
        (result.oversized, "search.skip_oversized"),
        (result.path_encoding, "search.skip_path"),
    ]
    .into_iter()
    .filter(|(count, _)| *count != 0)
    .map(|(count, key)| format!("{}: {count}", l.text(key)))
    .collect();
    if !skipped.is_empty() {
        let details = l.named("search.skipped", "{details}", &skipped.join(" · "));
        let _ = write!(html, r#"<p class="record-meta">{details}</p>"#);
    }
    let entries = l.named("search.entries", "{count}", &result.entries.to_string());
    let _ = write!(html, r#"<p class="record-meta">{entries}"#);
    if !by_path {
        let count = l.named(
            "search.text_files",
            "{count}",
            &result.text_files.to_string(),
        );
        let _ = write!(html, " · {count}");
    }
    html.push_str(".</p></div>");
    html
}

pub(super) fn result_href(home: &str, branch: &str, tip: Oid<'_>, path: &str, line: Option<usize>) -> Option<String> {
    let path = form_pct(path);
    let mut href = format!(
        "{home}?branch={branch}&expected_tip={}&path={path}",
        tip.as_str()
    );
    if let Some(line) = line.filter(|line| (1..=MAX_LINE_LINKS).contains(line)) {
        let _ = write!(href, "#L{line}");
    }
    (href.len() <= MAX_URI_BYTES).then_some(href)
}

fn result_path(home: &str, branch: &str, tip: Oid<'_>, hit: Hit<'_>) -> String {
    let label = escape(hit.path);
    if let Some(href) = result_href(home, branch, tip, hit.path, hit.line) {
        format!(
            r#"<a class="pull-title pr-text" href="{}" dir="auto">{label}</a>"#,
            escape(&href)
        )
    } else {
        format!(r#"<span class="pull-title pr-text" dir="auto">{label}</span>"#)
    }
}

fn results(l: Locale, s: Search<'_>, tip: Oid<'_>, result: Results<'_>) -> String {
    let title = l.tr("search.matches");
    let count = result.hits.len();
    let stats = summary(l, result, s.by_path);
    let mut html = format!(
        r#"<section class="panel pull-section" aria-labelledby="repo-search-results-title">
      <header class="panel-header"><h2 id="repo-search-results-title">{title}</h2>
        <span class="count">{count}</span></header>{stats}"#
    );
    if result.hits.is_empty() {
        html.push_str(&empty(l, "search", "search.none", "search.none_hint"));
    } else {
        let home = s.repo.slug.url();
        let branch = form_pct(s.branch);
        html.push_str(r#"<ol id="repo-search-results" class="comment-list">"#);
        for &hit in result.hits {
            html.push_str(r#"<li><div class="comment-meta">"#);
            html.push_str(&result_path(&home, &branch, tip, hit));
            if let Some(line) = hit.line {
                let label = l.named("search.line", "{line}", &line.to_string());
                let _ = write!(html, r#"<span class="record-meta">{label}</span>"#);
            }
            html.push_str("</div>");
            if let Some((before, matched, after)) = hit.snippet {
                html.push_str(r#"<p class="pr-text" dir="auto"><code>"#);
                html.push_str(&escape(before));
                if !matched.is_empty() {
                    let _ = write!(
                        html,
                        r#"<mark class="repo-search-match">{}</mark>"#,
                        escape(matched)
                    );
                }
                html.push_str(&escape(after));
                html.push_str("</code></p>");
            }
            html.push_str("</li>");
        }
        html.push_str("</ol>");
    }
    html.push_str("</section>");
    html
}

pub fn render(c: Chrome<'_>, s: Search<'_>) -> Result<String, Denial> {
    let slug = s.repo.slug;
    if !s.repo.features.search || !c.visible_repos.contains(&slug) {
        return Err(Denial::UnknownRepository);
    }
    let l = c.locale;
    let title = l.text("repo.search");
    let pin = s.tip.map_or_else(String::new, |tip| {
        format!(
            r#"<span class="state-chip"><code title="{}">{}</code></span>"#,
            escape(tip.as_str()),
            escape(tip.short(12)),
        )
    });
    let mut body = code::header(
        l,
        slug,
        "search",
        title,
        l.text("search.subtitle"),
        "",
        &pin,
        "",
    );
    let action = escape(&(slug.url() + "/search"));
    let scope = l.tr("search.scope");
    let _ = write!(
        body,
        r#"<section class="panel pull-section" aria-labelledby="repo-search-title">
      <header class="panel-header"><h2 id="repo-search-title">{scope}</h2></header>"#
    );
    if s.stale {
        let _ = write!(
            body,
            r#"<p class="comparison-note" role="status">{}</p>"#,
            l.tr("search.stale")
        );
    }
    body.push_str(&branch_picker(l, s, &action));
    body.push_str(&search_form(c, s, &action));
    body.push_str("</section>");

    if let (false, Some(tip), Some(result)) = (s.stale, s.tip, s.results) {
        body.push_str(&results(l, s, tip, result));
    }
    let limits = escape(
        &l.text("search.limits")
            .replace("{total}", &MAX_TEXT_MIB.to_string())
            .replace("{file}", &MAX_FILE_KIB.to_string()),
    );
    let _ = write!(
        body,
        r#"<p class="record-meta repo-search-limits">{limits}</p>"#
    );
    let repo = RepoChrome {
        active: RepoTab::Search,
        detail: false,
        branch: Some(s.branch),
        ..s.repo
    };
    Ok(document(
        l,
        title,
        &shell(c, Active::Repos, Some(repo), &body),
    ))
}
