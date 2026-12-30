// SPDX-License-Identifier: MIT
//! Common chrome for repository tools. All dynamic text is escaped by the
//! view that owns the corresponding form or table.
use super::*;

/// Reuse the repository Markdown allowlist. Raw HTML is always escaped.
pub fn document_body(markdown:&str)->Option<String>{
    readme::render(markdown)
}

/// Keep activity links pinned to a verified tip of the named branch.
pub fn commit_link(slug:&str,branch:&str,tip:&str,oid:&str)->Option<String>{
    Some(commit::url(Slug::from_catalog(slug)?,branch,code::Oid::from_git(tip)?,code::Oid::from_git(oid)?))
}

pub fn bilingual<'a>(l: Locale, ru: &'a str, en: &'a str) -> &'a str {
    if l == Locale::Ru {
        ru
    } else {
        en
    }
}

pub(super) fn inbox_link(l: Locale, slug: Slug<'_>) -> String {
    let title = bilingual(l, "Уведомления", "Notifications");
    format!(
        r#"<a class="btn ws-inbox" href="{}/notifications" title="{title}" aria-label="{title}">{}</a>"#,
        slug.url(),
        icon("bell")
    )
}

pub fn page(
    c: Chrome<'_>,
    mut r: RepoChrome<'_>,
    section: &str,
    title: &str,
    content: &str,
    can_write: bool,
) -> String {
    r.active = match section {
        "insights" | "notifications" => RepoTab::Insights,
        _ => RepoTab::Projects,
    };
    let base = r.slug.url();
    let mut links = String::new();
    for (op, ru, en) in [
        ("projects", "Доска", "Board"),
        ("actions", "Проверки", "Actions"),
        ("environments", "Среды", "Workspaces"),
        ("extensions", "Расширения", "Extensions"),
        ("releases", "Релизы", "Releases"),
        ("packages", "Пакеты", "Packages"),
        ("pages", "Сайт", "Pages"),
        ("notifications", "Уведомления", "Notifications"),
        ("insights", "Активность", "Activity"),
        ("rules", "Правила веток", "Branch rules"),
        ("organizations", "Организации", "Organizations"),
        ("security","Безопасность","Security"),
        ("webhooks","Вебхуки","Webhooks"),
    ] {
        if matches!(op,"security"|"webhooks")&&!r.features.admin {continue}
        if op == "environments" && !can_write {continue}
        let marker = current(section == op);
        let label = bilingual(c.locale, ru, en);
        let _ = write!(links, r#"<a href="{base}/{op}"{marker}>{label}</a>"#);
    }
    let nav = bilingual(c.locale, "Инструменты репозитория", "Repository tools");
    let style = if section == "organizations" { " ws-organization" } else { "" };
    let body = format!(
        r#"<section class="ws{style}"><nav class="ws-links" aria-label="{nav}">{links}</nav>{content}</section>"#
    );
    let at = format!("{base}/{section}");
    document(
        c.locale,
        &format!("{} · {}", title, r.slug.0),
        &shell_at(c, Active::Repos, Some(r), &body, Some(&at)),
    )
}
