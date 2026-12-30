// SPDX-License-Identifier: MIT
//! Search across the currently authorized repository catalogue.
use crate::{
    code::Oid,
    collab_view::{route_link, Number},
    csrf, document, escape, form_pct, hidden, icon,
    list_search::Section,
    search, shell_at,
    workspace::bilingual,
    Active, Chrome, Denial, Locale, RepoTab, Slug,
};
use std::fmt::Write as _;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    All,
    Files,
    Code,
    Issues,
    Pulls,
    Discussions,
}

impl Kind {
    pub const CONVERSATIONS: [Self; 3] = [Self::Issues, Self::Pulls, Self::Discussions];
    const FILTERS: [Self; 6] = [
        Self::All,
        Self::Files,
        Self::Code,
        Self::Issues,
        Self::Pulls,
        Self::Discussions,
    ];

    pub fn from_filter(value: &str) -> Option<Self> {
        Self::FILTERS.into_iter().find(|kind| kind.value() == value)
    }

    fn value(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Files => "files",
            Self::Code => "code",
            Self::Issues => "issues",
            Self::Pulls => "pulls",
            Self::Discussions => "discussions",
        }
    }

    fn label(self, locale: Locale) -> &'static str {
        match self {
            Self::All => bilingual(locale, "Все типы", "All types"),
            Self::Files => bilingual(locale, "Имена файлов", "File names"),
            Self::Code => bilingual(locale, "Содержимое файлов", "File contents"),
            Self::Issues => locale.text("repo.issues"),
            Self::Pulls => locale.text("repo.pulls"),
            Self::Discussions => locale.text("repo.discussions"),
        }
    }
}

fn title(locale: Locale) -> &'static str {
    bilingual(
        locale,
        "Поиск по репозиториям",
        "Search across repositories",
    )
}

pub(super) fn link(locale: Locale) -> String {
    let label = title(locale);
    format!(
        r#"<a class="btn forge-search-link" href="/search" title="{label}" aria-label="{label}">{}</a>"#,
        icon("search")
    )
}

pub enum Target {
    Git {
        branch: String,
        tip: String,
        line: Option<usize>,
    },
    Conversation {
        number: Number,
        reply: Option<Number>,
    },
}

pub struct Hit<'a> {
    pub repo: Slug<'a>,
    pub kind: Kind,
    pub title: String,
    pub excerpt: String,
    pub target: Target,
}

impl Hit<'_> {
    pub fn linkable(&self) -> bool {
        self.url().is_some()
    }

    fn url(&self) -> Option<String> {
        match &self.target {
            Target::Git { branch, tip, line } => search::result_href(
                &self.repo.url(),
                &form_pct(branch),
                Oid::from_git(tip)?,
                &self.title,
                *line,
            )
            .map(|href| escape(&href)),
            Target::Conversation { number, reply } => {
                let (tab, section) = match self.kind {
                    Kind::Issues => (RepoTab::Issues, Section::Issues),
                    Kind::Pulls => (RepoTab::Pulls, Section::Pulls),
                    Kind::Discussions => (RepoTab::Discussions, Section::Discussions),
                    _ => return None,
                };
                let base = route_link(self.repo, tab, Some(*number));
                Some(reply.map_or_else(|| escape(&base), |n| section.target(&base, n.get()).1))
            }
        }
    }
}

pub struct View<'a> {
    pub query: &'a str,
    pub kind: Kind,
    pub repository: Option<Slug<'a>>,
    pub rows: &'a [Hit<'a>],
    pub total: usize,
    pub page: usize,
    pub incomplete: bool,
    pub next: bool,
}

fn option(value: &str, label: &str, selected: bool) -> String {
    let mark = if selected { " selected" } else { "" };
    format!(
        r#"<option value="{}"{mark}>{}</option>"#,
        escape(value),
        escape(label)
    )
}

pub fn render(chrome: Chrome<'_>, result: View<'_>) -> Result<String, Denial> {
    let l = chrome.locale;
    let t = |a, b| bilingual(l, a, b);
    let name = title(l);
    if result
        .repository
        .is_some_and(|s| !chrome.visible_repos.contains(&s))
        || result
            .rows
            .iter()
            .any(|hit| !chrome.visible_repos.contains(&hit.repo))
    {
        return Err(Denial::UnknownRepository);
    }
    let options = Kind::FILTERS
        .into_iter()
        .map(|k| option(k.value(), k.label(l), k == result.kind))
        .collect::<String>();
    let mut repos = option(
        "",
        t("Все доступные", "All accessible"),
        result.repository.is_none(),
    );
    for &slug in chrome.visible_repos {
        repos.push_str(&option(slug.0, slug.0, result.repository == Some(slug)));
    }
    let proof = csrf(chrome.session.csrf);
    let mut body = format!(
        r#"<section class="forge-search-page"><h1>{name}</h1>
        <form class="pr-create-form" method="post" action="/search" role="search">
          {proof}
          <label class="pr-wide">{}<input name="query" type="search" value="{}" maxlength="128" required autocomplete="off" spellcheck="false"></label>
          <label>{}<select name="repository">{repos}</select></label>
          <label>{}<select name="kind">{options}</select></label>
          <button type="submit" class="button button-primary">{}{}</button>
        </form></section>"#,
        t("Запрос", "Search term"),
        escape(result.query),
        t("Репозиторий", "Repository"),
        t("Тип результата", "Result type"),
        icon("search"),
        t("Найти", "Search")
    );
    if !result.query.is_empty() {
        let _ = write!(
            body,
            r#"<section class="panel pull-section" aria-labelledby="forge-search-results-title">
          <header class="panel-header"><h2 id="forge-search-results-title">{}</h2><span class="count">{}</span></header>"#,
            t("Результаты", "Results"),
            result.total
        );
        if result.incomplete {
            let _ = write!(body, r#"<p id="forge-search-incomplete" class="pull-description">{}</p>"#,
                t("Часть файлов или репозиториев не вошла в поиск. Уточните запрос или выберите репозиторий.",
                  "Search reached its scan limits. Refine the query or select a repository."));
        }
        if result.rows.is_empty() {
            let _ = write!(
                body,
                r#"<p class="pull-description">{}</p>"#,
                t("Совпадений нет.", "No matches.")
            );
        } else {
            body.push_str(r#"<ol id="forge-search-results" class="comment-list">"#);
            for hit in result.rows {
                let _ = write!(
                    body,
                    r#"<li><div class="comment-meta"><span class="record-meta">{} · {}</span></div>"#,
                    escape(hit.repo.0),
                    hit.kind.label(l)
                );
                let label = match &hit.target {
                    Target::Conversation { number, .. } => format!("#{number} {}", hit.title),
                    _ => hit.title.clone(),
                };
                if let Some(url) = hit.url() {
                    let _ = write!(
                        body,
                        r#"<a class="pull-title pr-text" href="{url}" dir="auto">{}</a>"#,
                        escape(&label)
                    );
                } else {
                    let _ = write!(
                        body,
                        r#"<span class="pr-text" dir="auto">{}</span>"#,
                        escape(&label)
                    );
                }
                if !hit.excerpt.is_empty() {
                    let _ = write!(
                        body,
                        r#"<p class="pr-text" dir="auto">{}</p>"#,
                        escape(&hit.excerpt)
                    );
                }
                body.push_str("</li>");
            }
            body.push_str("</ol>");
        }
        if result.page > 1 || result.next {
            let _ = write!(
                body,
                r#"<form class="repo-pagination" method="post" action="/search">{proof}{}{}{}"#,
                hidden("query", result.query),
                hidden("kind", result.kind.value()),
                hidden("repository", result.repository.map_or("", |slug| slug.0))
            );
            if result.page > 1 {
                let _ = write!(
                    body,
                    r#"<button class="btn" name="page" value="{}">{}</button>"#,
                    result.page - 1,
                    t("Назад", "Previous")
                );
            }
            if result.next {
                let _ = write!(
                    body,
                    r#"<button class="btn" name="page" value="{}">{}</button>"#,
                    result.page + 1,
                    t("Далее", "Next")
                );
            }
            body.push_str("</form>");
        }
        body.push_str("</section>");
    }
    Ok(document(
        l,
        name,
        &shell_at(chrome, Active::Repos, None, &body, Some("/search")),
    ))
}
