// SPDX-License-Identifier: MIT
//! Account views render already authorized settings and session labels.
use crate::*;
pub mod two_factor;

pub struct ActiveSession<'a> {
    pub id: i64,
    pub expires: i64,
    pub current: bool,
    pub reference: &'a str,
}

pub struct SshKey<'a> {
    pub id: &'a str,
    pub fingerprint: &'a str,
    pub label: &'a str,
}

pub fn ssh_keys(c: Chrome<'_>, keys: &[SshKey<'_>]) -> String {
    let l = c.locale;
    let title = language(l, "SSH keys", "Ключи SSH");
    let notice = language(l, "These keys use your current repository permissions.", "Ключи используют ваши текущие права доступа к репозиториям.");
    let label = language(l, "Key name", "Название ключа");
    let public = language(l, "Ed25519 public key", "Открытый ключ Ed25519");
    let add = language(l, "Add SSH key", "Добавить ключ SSH");
    let remove = language(l, "Revoke", "Отозвать");
    let token = csrf(c.session.csrf);
    let navigation = navigation(l, "ssh", true);
    let mut list = String::new();
    for key in keys {
        let label = escape(key.label);
        let fingerprint = escape(key.fingerprint);
        let id = hidden("id", key.id);
        let _ = write!(list, r#"<li class="account-card"><p><strong>{label}</strong></p><p><code>{fingerprint}</code></p>
            <form method="post" action="/account/ssh-keys">{token}{id}<button class="btn" name="action" value="remove">{remove}</button></form></li>"#);
    }
    let body = format!(r#"<section class="account-hub"><header class="page-heading"><h1>{title}</h1></header>{navigation}
        <section class="panel account-card"><p>{notice}</p><form class="account-fields" method="post" action="/account/ssh-keys">
            {token}<label for="ssh-key-label">{label}<input id="ssh-key-label" name="label" maxlength="48" required></label>
            <label for="ssh-key-public">{public}<textarea id="ssh-key-public" name="key" rows="3" maxlength="512" required spellcheck="false"></textarea></label>
            <button class="btn btn-primary" name="action" value="add">{add}</button></form></section><ul class="account-activity">{list}</ul></section>"#);
    document(l, title, &shell_at(c, Active::Profile, None, &body, Some("/account/ssh-keys")))
}

fn language(l: Locale, en: &'static str, ru: &'static str) -> &'static str {
    match l {
        Locale::En => en,
        Locale::Ru => ru,
    }
}

fn navigation(l: Locale, active: &str, ssh: bool) -> String {
    let ssh_link = if ssh {
        format!("<a href=\"/account/ssh-keys\"{}>{}</a>", current(active == "ssh"), language(l, "SSH keys", "Ключи SSH"))
    } else { String::new() };
    format!("<nav class=\"account-tabs\" aria-label=\"{}\"><a href=\"/account\"{}>{}</a><a href=\"/account/security\"{}>{}</a>{ssh_link}</nav>",
        language(l,"Account settings","Настройки учётной записи"),current(active=="profile"),language(l,"Profile","Профиль"),
        current(active=="security"),language(l,"Password and sessions","Пароль и сеансы"))
}

pub fn author(name: &str) -> String {
    let bytes = name.as_bytes();
    if bytes.len() <= 32
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_' | b'.')
        })
    {
        format!("<a class=\"forge-author\" href=\"/u/{name}\" translate=\"no\">{name}</a>")
    } else {
        escape(name)
    }
}

pub fn profile_settings(c: Chrome<'_>, display: &str, bio: &str, version: i64, ssh: bool) -> String {
    let l = c.locale;
    let t = |en, ru| language(l, en, ru);
    let title = t("Profile settings", "Настройки профиля");
    let user = c.session.actor.name;
    let profile = author(user);
    let (display, bio) = (escape(display), escape(bio));
    let token = csrf(c.session.csrf);
    let navigation = navigation(l, "profile", ssh);
    let body = format!("<section class=\"account-hub\"><header class=\"page-heading\"><h1>{title}</h1><p>{profile}</p></header>{navigation}\
        <nav class=\"account-catalogue-links\" aria-label=\"{}\"><a href=\"/?filter=starred\">{}</a><a href=\"/?filter=pinned\">{}</a></nav>\
        <section class=\"panel account-card\"><p>{}</p><form class=\"account-fields\" method=\"post\" action=\"/account/profile\">{token}\
        <input type=\"hidden\" name=\"version\" value=\"{version}\"><label for=\"account-display\">{}\
        <input type=\"text\" id=\"account-display\" name=\"display_name\" maxlength=\"80\" value=\"{display}\" autocomplete=\"nickname\"></label>\
        <label for=\"account-bio\">{}<textarea id=\"account-bio\" name=\"bio\" rows=\"4\" maxlength=\"320\">\n{bio}</textarea></label>\
        <button class=\"btn btn-primary\">{}</button></form></section></section>",
        t("Personal repositories","Мои репозитории"),t("Starred repositories","Репозитории со звездой"),t("Pinned repositories","Закреплённые репозитории"),
        t("Other signed-in Forge users can see these fields.","Эти поля видят вошедшие пользователи Forge."),
        t("Display name","Отображаемое имя"),t("Bio","О себе"),t("Save profile","Сохранить профиль"));
    document(
        l,
        title,
        &shell_at(c, Active::Profile, None, &body, Some("/account")),
    )
}

#[derive(Clone, Copy)]
pub enum ActivityKind {
    IssueOpened,
    IssueComment,
    IssueClosed,
    IssueReopened,
    PullOpened,
    PullComment,
    PullMerged,
    PullClosed,
    DiscussionStarted,
    DiscussionReply,
    Push,
}

impl ActivityKind {
    fn label(self, l: Locale) -> &'static str {
        let (en, ru) = match self {
            Self::IssueOpened => ("Opened an issue", "Открыта задача"),
            Self::IssueComment => ("Commented on an issue", "Добавлен комментарий к задаче"),
            Self::IssueClosed => ("Closed an issue", "Задача закрыта"),
            Self::IssueReopened => ("Reopened an issue", "Задача открыта снова"),
            Self::PullOpened => ("Opened a pull request", "Открыт запрос на слияние"),
            Self::PullComment => (
                "Commented on a pull request",
                "Добавлен комментарий к запросу",
            ),
            Self::PullMerged => ("Merged a pull request", "Запрос на слияние принят"),
            Self::PullClosed => ("Closed a pull request", "Запрос на слияние закрыт"),
            Self::DiscussionStarted => ("Started a discussion", "Начато обсуждение"),
            Self::DiscussionReply => ("Replied in a discussion", "Добавлен ответ в обсуждении"),
            Self::Push => ("Updated a branch", "Ветка обновлена"),
        };
        language(l, en, ru)
    }
    fn section(self) -> Option<&'static str> {
        match self {
            Self::IssueOpened | Self::IssueComment | Self::IssueClosed | Self::IssueReopened => {
                Some("issues")
            }
            Self::PullOpened | Self::PullComment | Self::PullMerged | Self::PullClosed => {
                Some("pulls")
            }
            Self::DiscussionStarted | Self::DiscussionReply => Some("discussions"),
            Self::Push => None,
        }
    }
}

pub struct Activity<'a> {
    pub slug: Slug<'a>,
    pub kind: ActivityKind,
    pub number: Option<u32>,
    pub title: &'a str,
    pub when: i64,
}

pub fn profile_card(
    c: Chrome<'_>,
    name: &str,
    display: &str,
    bio: &str,
    activity: &[Activity<'_>],
) -> String {
    let l = c.locale;
    let t = |en, ru| language(l, en, ru);
    let label = if display.is_empty() { name } else { display };
    let title = escape(label);
    let name_text = escape(name);
    let initial = label
        .chars()
        .next()
        .unwrap_or('·')
        .to_uppercase()
        .collect::<String>();
    let mut body = format!("<section class=\"account-hub\"><header class=\"page-heading account-card-heading\">\
        <span class=\"avatar\" aria-hidden=\"true\">{}</span><div><h1>{title}</h1><p translate=\"no\">@{name_text}</p></div></header>",escape(&initial));
    if !bio.is_empty() {
        let _ = write!(body, "<p class=\"account-bio\">{}</p>", escape(bio));
    }
    if c.session.actor.name == name {
        let _ = write!(
            body,
            "<p><a class=\"btn button-neutral\" href=\"/account\">{}</a></p>",
            t("Edit profile", "Изменить профиль")
        );
    }
    let _ = write!(
        body,
        "<section class=\"panel account-card\"><h2>{}</h2>",
        t("Recent activity", "Последняя активность")
    );
    let mut rows = String::new();
    for row in activity
        .iter()
        .filter(|row| c.visible_repos.contains(&row.slug))
    {
        let Some((iso, display)) = stamp(row.when) else {
            continue;
        };
        let url = row.slug.url();
        let item = match (row.kind.section(), row.number) {
            (Some(section), Some(number)) if number > 0 => format!("{url}/{section}/{number}"),
            (None, None) => url.clone(),
            _ => continue,
        };
        let _=write!(rows,"<li><div><span class=\"muted\">{}</span><p><a href=\"{item}\">{}</a></p></div>\
            <p class=\"account-activity-meta\"><a href=\"{url}\" translate=\"no\">{}</a> · <time datetime=\"{iso}\">{display} UTC</time></p></li>",
            row.kind.label(l),escape(row.title),row.slug.0);
    }
    if rows.is_empty() {
        let _ = write!(
            body,
            "<p class=\"muted\">{}</p>",
            t(
                "No visible repository activity yet.",
                "Пока нет видимой активности в репозиториях."
            )
        );
    } else {
        let _ = write!(body, "<ul class=\"account-sessions\">{rows}</ul>");
    }
    body.push_str("</section></section>");
    let route = format!("/u/{name}");
    document(
        l,
        label,
        &shell_at(c, Active::Repos, None, &body, Some(&route)),
    )
}

pub fn security(c: Chrome<'_>, sessions: &[ActiveSession<'_>], ssh: bool) -> String {
    let l = c.locale;
    let t = |en, ru| language(l, en, ru);
    let title = t("Password and sessions", "Пароль и сеансы");
    let token = csrf(c.session.csrf);
    let who = escape(c.session.actor.name);
    let mut body = format!("<section class=\"account-hub\"><header class=\"page-heading\"><h1>{title}</h1><p>@{who}</p></header>");
    body.push_str(&navigation(l, "security", ssh));
    let _ = write!(body, r#"<section class="panel account-card"><h2>{}</h2><p>{}</p><a class="btn" href="/account/two-factor">{}</a></section>"#,
        t("Two-factor authentication", "Двухфакторная аутентификация"),
        t("Use a code from an authenticator app when signing in.", "Подтверждайте вход кодом из приложения-аутентификатора."),
        t("Manage protection", "Управление защитой"));
    let _ = write!(body, "<section class=\"panel account-card\"><h2>{}</h2><p>{}</p><form class=\"account-fields\" method=\"post\" action=\"/account/security/password\">{token}",
        t("Change password", "Сменить пароль"),
        t("Use at least 12 characters. Changing your password signs out your other sessions.",
          "Используйте не менее 12 символов. Смена пароля завершит остальные сеансы."));
    for (name, label, completion, min) in [
        (
            "current",
            t("Current password", "Текущий пароль"),
            "current-password",
            "",
        ),
        (
            "replacement",
            t("New password", "Новый пароль"),
            "new-password",
            " minlength=\"12\"",
        ),
        (
            "confirmation",
            t("Confirm new password", "Повторите новый пароль"),
            "new-password",
            " minlength=\"12\"",
        ),
    ] {
        let _ = write!(body, "<label for=\"account-{name}\">{label}<input type=\"password\" id=\"account-{name}\" name=\"{name}\" autocomplete=\"{completion}\" maxlength=\"512\"{min} required></label>");
    }
    let _ = write!(
        body,
        "<button class=\"btn btn-primary\">{}</button></form></section>",
        t("Change password", "Сменить пароль")
    );

    let _ = write!(body, "<section class=\"panel account-card\" id=\"account-sessions\"><h2>{}</h2><ul class=\"account-sessions\">", t("Active sessions", "Активные сеансы"));
    for row in sessions {
        let label = if row.current {
            t("This browser", "Этот браузер")
        } else {
            t("Session", "Сеанс")
        };
        let button = if row.current {
            t("Sign out", "Выйти")
        } else {
            t("Revoke session", "Завершить сеанс")
        };
        let expires = stamp(row.expires)
            .map(|(iso, display)| format!("<time datetime=\"{iso}\">{display} UTC</time>"))
            .unwrap_or_default();
        let _ = write!(body, "<li><div><strong>{label}</strong> <span class=\"muted\">#{}</span><p>{} {expires}</p></div>\
             <form method=\"post\" action=\"/account/security/sessions\">{token}<input type=\"hidden\" name=\"action\" value=\"one\">\
             <input type=\"hidden\" name=\"id\" value=\"{}\"><input type=\"hidden\" name=\"ref\" value=\"{}\">\
             <button class=\"btn\">{button}</button></form></li>",row.id,t("Expires", "Истекает"),row.id,escape(row.reference));
    }
    body.push_str("</ul>");
    if sessions.iter().any(|row| !row.current) {
        let _ = write!(body, "<form method=\"post\" action=\"/account/security/sessions\">{token}\
            <input type=\"hidden\" name=\"action\" value=\"others\"><button class=\"btn button-neutral\">{}</button></form>",
            t("Sign out other sessions", "Завершить остальные сеансы"));
    }
    body.push_str("</section></section>");
    document(
        l,
        title,
        &shell_at(c, Active::Account, None, &body, Some("/account/security")),
    )
}
