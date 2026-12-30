// SPDX-License-Identifier: MIT
//! Common chrome for repository tools. All dynamic text is escaped by the
//! view that owns the corresponding form or table.
use super::*;

/// Reuse the repository Markdown allowlist. Raw HTML is always escaped.
pub fn document_body(markdown: &str) -> Option<String> {
    readme::render(markdown)
}

/// Keep activity links pinned to a verified tip of the named branch.
pub fn commit_link(slug: &str, branch: &str, tip: &str, oid: &str) -> Option<String> {
    Some(commit::url(
        Slug::from_catalog(slug)?,
        branch,
        code::Oid::from_git(tip)?,
        code::Oid::from_git(oid)?,
    ))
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
    archived: bool,
) -> String {
    r.active = match section {
        "insights" | "notifications" => RepoTab::Insights,
        _ => RepoTab::Projects,
    };
    let base = r.slug.url();
    let t = |a: &'static str, b: &'static str| bilingual(c.locale, a, b);
    let mut links = String::new();
    let mut groups: [String; 3] = Default::default();
    for (group, op, ru, en, symbol) in [
        (0, "projects", "Доска", "Board", "board"),
        (0, "environments", "Среды", "Workspaces", "terminal"),
        (0, "actions", "Проверки", "Actions", "approved"),
        (1, "releases", "Релизы", "Releases", "tag"),
        (1, "packages", "Пакеты", "Packages", "archive"),
        (1, "pages", "Сайт", "Pages", "readme"),
        (0, "notifications", "Уведомления", "Notifications", "bell"),
        (0, "insights", "Активность", "Activity", "insights"),
        (0, "organizations", "Организации", "Organizations", "users"),
        (1, "extensions", "Расширения", "Extensions", "plus"),
        (1, "dependencies", "Зависимости", "Dependencies", "branch"),
        (1, "lfs-locks", "Блокировки Git LFS", "Git LFS locks", "lock"),
        (2, "rules", "Правила веток", "Branch rules", "branch"),
        (2, "security", "Безопасность", "Security", "lock"),
        (2, "webhooks", "Вебхуки", "Webhooks", "link"),
    ] {
        if matches!(op, "security" | "webhooks") && !r.features.admin
            || op == "environments" && !can_write
        {
            continue;
        }
        let active = op == section;
        let quick = matches!(
            op,
            "projects" | "environments" | "actions" | "releases" | "packages" | "pages"
        );
        let label = t(ru, en);
        if quick || active {
            let marker = current(active);
            let _ = write!(links, r#"<a href="{base}/{op}"{marker}>{label}</a>"#);
        }
        let _ = write!(
            groups[group],
            r#"<a href="{base}/{op}">{}{label}</a>"#,
            icon(symbol)
        );
    }
    let nav = t("Инструменты репозитория", "Repository tools");
    let style = if section == "organizations" {
        " ws-organization"
    } else {
        ""
    };
    let mut menu = String::new();
    for (group, caption) in groups.into_iter().zip([
        t("Работа над кодом", "Development"),
        t("Публикация", "Publishing"),
        t("Управление", "Management"),
    ]) {
        if !group.is_empty() {
            let _ = write!(menu, r#"<div><small>{caption}</small>{group}</div>"#);
        }
    }
    let notice = if archived {
        format!(
            r#"<p class="ws-warning" role="status">{}</p>"#,
            c.locale.tr("code.archived")
        )
    } else {
        String::new()
    };
    let body = format!(
        r#"<section class="ws{style}"><nav class="ws-links" aria-label="{nav}">{links}<details class="ws-switch"><summary>{} {}</summary><div class="ws-menu">{menu}</div></details></nav>{notice}{content}</section>"#,
        t("Все разделы", "All tools"),
        icon("down")
    );
    let at = format!("{base}/{section}");
    document(
        c.locale,
        &format!("{} · {}", title, r.slug.0),
        &shell_at(c, Active::Repos, Some(r), &body, Some(&at)),
    )
}
