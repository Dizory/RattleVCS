// SPDX-License-Identifier: MIT
//! Account views render already authorized settings and session labels.
use crate::*;

pub struct ActiveSession<'a> {
    pub id: i64,
    pub expires: i64,
    pub current: bool,
    pub reference: &'a str,
}

fn language(l: Locale, en: &'static str, ru: &'static str) -> &'static str {
    match l {
        Locale::En => en,
        Locale::Ru => ru,
    }
}

pub fn security(c: Chrome<'_>, sessions: &[ActiveSession<'_>]) -> String {
    let l = c.locale;
    let t = |en, ru| language(l, en, ru);
    let title = t("Password and sessions", "Пароль и сеансы");
    let token = csrf(c.session.csrf);
    let who = escape(c.session.actor.name);
    let mut body = format!("<section class=\"account-hub\"><header class=\"page-heading\"><h1>{title}</h1><p>@{who}</p></header>");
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
