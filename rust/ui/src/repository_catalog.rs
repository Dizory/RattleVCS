// SPDX-License-Identifier: MIT
//! Presentation for authorized repository catalogue data and scoped forms.
use crate::*;

#[derive(Clone, Copy, Default)]
pub struct Card<'a> {
    pub description: &'a str,
    pub topics: &'a [String],
    pub version: i64,
    pub archived: bool,
    pub starred: bool,
    pub pinned: bool,
    pub stars: i64,
}

#[derive(Clone, Copy)]
pub struct Row<'a> {
    pub slug: Slug<'a>,
    pub details: Option<Card<'a>>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Filter {
    #[default]
    All,
    Starred,
    Pinned,
    Active,
    Archived,
}

impl Filter {
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "" | "all" => Self::All,
            "starred" => Self::Starred,
            "pinned" => Self::Pinned,
            "active" => Self::Active,
            "archived" => Self::Archived,
            _ => return None,
        })
    }
    fn key(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Starred => "starred",
            Self::Pinned => "pinned",
            Self::Active => "active",
            Self::Archived => "archived",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Search<'a> {
    pub filter: Filter,
    pub topic: &'a str,
    pub visible_topics: &'a [String],
    pub page: usize,
    pub pages: usize,
    pub count: usize,
}

impl Search<'_> {
    pub(super) fn return_to(self, query: &str) -> String {
        self.page_url(query, self.page)
    }

    fn page_url(self, query: &str, page: usize) -> String {
        let mut fields = Vec::new();
        if !query.is_empty() {
            fields.push(format!("q={}", form_pct(query)));
        }
        if self.filter != Filter::All {
            fields.push(format!("filter={}", self.filter.key()));
        }
        if !self.topic.is_empty() {
            fields.push(format!("topic={}", form_pct(self.topic)));
        }
        if page > 1 {
            fields.push(format!("page={page}"));
        }
        if fields.is_empty() {
            String::from("/")
        } else {
            format!("/?{}", fields.join("&"))
        }
    }
}

pub(super) fn pagination(c: Chrome<'_>, state: Search<'_>) -> String {
    if state.pages <= 1 {
        return String::new();
    }
    let l = c.locale;
    let t = |en, ru| words(l, en, ru);
    let mut html = format!(
        "<nav class=\"catalogue-pagination\" aria-label=\"{}\">",
        t("Repository pages", "Страницы репозиториев")
    );
    if state.page > 1 {
        let url = escape(&state.page_url(c.query, state.page - 1));
        let _ = write!(
            html,
            "<a rel=\"prev\" class=\"btn button-neutral\" href=\"{url}\">{}</a>",
            t("Previous page", "Предыдущая страница")
        );
    }
    let _ = write!(
        html,
        "<span>{} {} {} {}</span>",
        t("Page", "Страница"),
        state.page,
        t("of", "из"),
        state.pages
    );
    if state.page < state.pages {
        let url = escape(&state.page_url(c.query, state.page + 1));
        let _ = write!(
            html,
            "<a rel=\"next\" class=\"btn button-neutral\" href=\"{url}\">{}</a>",
            t("Next page", "Следующая страница")
        );
    }
    html.push_str("</nav>");
    html
}

fn words(l: Locale, en: &'static str, ru: &'static str) -> &'static str {
    match l {
        Locale::En => en,
        Locale::Ru => ru,
    }
}

pub(super) fn filters(c: Chrome<'_>, state: Search<'_>) -> String {
    let l = c.locale;
    let t = |en, ru| words(l, en, ru);
    let mut html = format!(
        r#"<form class="catalogue-filters" action="/" method="get"><label>{}<input type="search" name="q" value="{}" maxlength="64"></label>
        <label>{}<select name="filter">"#,
        t("Name or description", "Имя или описание"),
        escape(c.query),
        t("Repositories", "Репозитории")
    );
    for (filter, label) in [
        (Filter::All, t("All", "Все")),
        (Filter::Starred, t("Starred", "Со звездой")),
        (Filter::Pinned, t("Pinned", "Закреплённые")),
        (Filter::Active, t("Active", "Активные")),
        (Filter::Archived, t("Archived", "Архивные")),
    ] {
        let selected = if filter == state.filter {
            " selected"
        } else {
            ""
        };
        let _ = write!(
            html,
            "<option value=\"{}\"{selected}>{label}</option>",
            filter.key()
        );
    }
    let _ = write!(
        html,
        "</select></label><label>{}<select name=\"topic\"><option value=\"\">{}</option>",
        t("Topic", "Тема"),
        t("Any topic", "Все темы")
    );
    for topic in state.visible_topics {
        let selected = if topic == state.topic {
            " selected"
        } else {
            ""
        };
        let value = escape(topic);
        let _ = write!(html, "<option value=\"{value}\"{selected}>{value}</option>");
    }
    if !state.topic.is_empty()
        && !state
            .visible_topics
            .iter()
            .any(|topic| topic == state.topic)
    {
        let topic = escape(state.topic);
        let _ = write!(html, "<option value=\"{topic}\" selected>{topic}</option>");
    }
    let _ = write!(
        html,
        "</select></label><button class=\"btn button-neutral\">{}</button></form>",
        t("Filter", "Фильтровать")
    );
    html
}

pub(super) fn row(l: Locale, card: Row<'_>) -> String {
    let slug = card.slug.0;
    let Some(detail) = card.details else {
        return slug.to_owned();
    };
    let t = |en, ru| words(l, en, ru);
    let mut html = format!("<span class=\"catalogue-repository\"><strong>{slug}</strong>");
    if !detail.description.is_empty() {
        let _ = write!(
            html,
            "<span class=\"catalogue-description\">{}</span>",
            escape(detail.description)
        );
    }
    if !detail.topics.is_empty() || detail.pinned || detail.archived || detail.stars > 0 {
        html.push_str("<span class=\"catalogue-labels\">");
        if detail.pinned {
            let _ = write!(html, "<span>{}</span>", t("Pinned", "Закреплён"));
        }
        if detail.archived {
            let _ = write!(html, "<span>{}</span>", t("Archived", "В архиве"));
        }
        if detail.stars > 0 {
            let _ = write!(
                html,
                "<span>{} <span aria-label=\"{}\">{}</span></span>",
                icon("star"),
                t("Stars", "Звёзды"),
                detail.stars
            );
        }
        for tag in detail.topics {
            let _ = write!(
                html,
                "<span class=\"catalogue-topic\">{}</span>",
                escape(tag)
            );
        }
        html.push_str("</span>");
    }
    html.push_str("</span>");
    html
}

pub(super) fn about(c: Chrome<'_>, slug: Slug<'_>, card: Card<'_>, editable: bool) -> String {
    let l = c.locale;
    let t = |en, ru| words(l, en, ru);
    let url = slug.url();
    let caption = t("About this repository", "О репозитории");
    let mut html = format!(
        "<section class=\"panel catalogue-about\" id=\"repository-about\" aria-label=\"{caption}\"><div class=\"catalogue-about-copy\">"
    );
    if !card.description.is_empty() {
        let _ = write!(html, "<p>{}</p>", escape(card.description));
    }
    if !card.topics.is_empty() {
        html.push_str("<div class=\"catalogue-labels\">");
        for topic in card.topics {
            let _ = write!(
                html,
                "<a class=\"catalogue-topic\" href=\"/?topic={}\">{}</a>",
                form_pct(topic),
                escape(topic)
            );
        }
        html.push_str("</div>");
    }
    if editable && !card.archived {
        let _ = write!(
            html,
            "<a href=\"{url}/settings#repository-details\">{}</a>",
            t("Edit repository details", "Изменить сведения о репозитории")
        );
    }
    html.push_str("</div><div class=\"catalogue-preferences\">");
    let token = csrf(c.session.csrf);
    for (action, label, on, symbol, count) in [
        (
            if card.starred { "unstar" } else { "star" },
            if card.starred {
                t("Starred", "Со звездой")
            } else {
                t("Star", "Поставить звезду")
            },
            card.starred,
            "star",
            Some(card.stars),
        ),
        (
            if card.pinned { "unpin" } else { "pin" },
            if card.pinned {
                t("Pinned", "Закреплён")
            } else {
                t("Pin", "Закрепить")
            },
            card.pinned,
            "pin",
            None,
        ),
    ] {
        let count = count.map_or_else(String::new, |value| {
            format!("<span class=\"count\">{value}</span>")
        });
        let _ = write!(
            html,
            "<form method=\"post\" action=\"{url}/preferences\">{token}\
            <button class=\"btn button-neutral\" name=\"action\" value=\"{action}\" aria-pressed=\"{on}\">{} {label}{count}</button></form>",
            icon(symbol)
        );
    }
    html.push_str("</div></section>");
    html
}

pub fn repository_settings(l: Locale, repo: Slug<'_>, token: Csrf<'_>, card: Card<'_>) -> String {
    let t = |en, ru| words(l, en, ru);
    let url = repo.url();
    let mut html = format!(
        "<section class=\"panel catalogue-about catalogue-settings\" id=\"repository-details\"><h2>{}</h2>",
        t("Repository details", "Сведения о репозитории")
    );
    if card.archived {
        let _ = write!(
            html,
            "<p role=\"status\">{}</p>",
            t(
                "Restore the repository to edit its details.",
                "Восстановите репозиторий, чтобы изменить сведения."
            )
        );
    } else {
        let _ = write!(
            html,
            "<form class=\"account-fields\" method=\"post\" action=\"{url}/settings/details\">{}\
            <input type=\"hidden\" name=\"version\" value=\"{}\"><label>{}<input type=\"text\" name=\"description\" maxlength=\"240\" value=\"{}\"></label>\
            <label>{}<input type=\"text\" name=\"topics\" maxlength=\"420\" value=\"{}\" aria-describedby=\"repo-topics-help\"></label>\
            <p id=\"repo-topics-help\" class=\"muted\">{}</p><button class=\"btn btn-primary\">{}</button></form>",
            csrf(token),
            card.version,
            t("Description", "Описание"),
            escape(card.description),
            t("Topics", "Темы"),
            escape(&card.topics.join(", ")),
            t(
                "Separate up to 12 topics with commas. Use letters a–z, digits and hyphens.",
                "До 12 тем через запятую. Используйте буквы a–z, цифры и дефисы."
            ),
            t("Save details", "Сохранить сведения")
        );
    }
    html.push_str("</section>");
    html
}
