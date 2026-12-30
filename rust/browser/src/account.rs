// SPDX-License-Identifier: MIT
//! Browser account pages. The router owns the publication gate and framing.
use super::*;
use human_auth::{account as self_auth, Secret};
use workspace::human_profile as profiles;

const SECURITY: &str = "/account/security";
pub(super) const PASSWORD_CHANGED: &str = "/account/security?changed=password";
const SESSION_REVOKED: &str = "/account/security?changed=session";
const PROFILE_SAVED: &str = "/account?changed=profile";

pub(super) fn visible(
    db: &Db,
    f: &volume::Fence,
    session: &self_auth::Account,
    digest: &[u8; 32],
) -> Option<Vec<String>> {
    let maintenance = f.maintenance()?;
    let registered = repo_create::registered(db)?;
    repo_create::census(maintenance, &registered, None, false)?;
    let mut visible = Vec::new();
    for slug in registered {
        if maintenance.is_hot() && slug != f.slug && !maintenance.browser_peer(&slug) {
            continue;
        }
        if browser_issue::principal(db, &slug, digest)?
            .is_some_and(|p| p.name == session.name && p.csrf == session.csrf)
        {
            visible.push(slug);
        }
    }
    Some(visible)
}

fn show(
    f: &volume::Fence,
    digest: &[u8; 32],
    l: browser_discussion::Words,
    notice: Option<&str>,
    status: u16,
) -> Reply {
    let view = (|| {
        let db = Db::open(f, false)?;
        db.check_schema(f, false)?;
        let Some(session) = self_auth::current(&db, digest)? else {
            return Some((303, "/login".into()));
        };
        let repos = visible(&db, f, &session, digest)?;
        let slugs = repos
            .iter()
            .map(|name| rv_ui::Slug::from_catalog(name))
            .collect::<Option<Vec<_>>>()?;
        let rows = self_auth::sessions(&db, &session, digest)?;
        let views = rows
            .iter()
            .map(|row| rv_ui::account::ActiveSession {
                id: row.id,
                expires: row.expires,
                current: row.current,
                reference: &row.reference,
            })
            .collect::<Vec<_>>();
        human_auth::finish(f, db)?;
        let html = rv_ui::account::security(chrome(&session, &slugs, l, notice)?, &views, workspace::ssh_account::enabled(f));
        Some((status, html))
    })();
    view.unwrap_or_else(unavailable)
}

pub(super) fn chrome<'a>(
    session: &'a self_auth::Account,
    slugs: &'a [rv_ui::Slug<'a>],
    l: browser_discussion::Words,
    notice: Option<&'a str>,
) -> Option<rv_ui::Chrome<'a>> {
    Some(rv_ui::Chrome {
        locale: if l.ru {
            rv_ui::Locale::Ru
        } else {
            rv_ui::Locale::En
        },
        diff_layout: Default::default(),
        session: rv_ui::Session {
            actor: rv_ui::Account {
                name: &session.name,
                role: session.role,
            },
            csrf: rv_ui::Csrf::from_session(&session.csrf)?,
        },
        visible_repos: slugs,
        query: "",
        notice: notice.map(|text| rv_ui::Notice {
            text,
            russian_fallback: false,
        }),
    })
}

pub(super) fn page(f: &volume::Fence, path: &str, cookies: &[&str]) -> Reply {
    let l = browser_discussion::locale(cookies);
    let digest = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) if owned_fd::profile_name(path).is_some() => return not_found(),
        Some(None) => return (303, "/login".into()),
        None => return bad_head(),
    };
    if let Some(name) = owned_fd::profile_name(path) {
        return profile_card(f, &digest, l, name);
    }
    if path == workspace::ssh_account::PATH {
        return workspace::ssh_account::page(f, &digest, l);
    }
    if path == workspace::two_factor::PATH {
        return workspace::two_factor::page(f, &digest, l);
    }
    if matches!(path, "/account" | PROFILE_SAVED) {
        let notice = (path == PROFILE_SAVED).then(|| l.t("Профиль сохранён.", "Profile saved."));
        return profile_settings(f, &digest, l, notice, 200);
    }
    let notice = match path {
        PASSWORD_CHANGED => Some(l.t(
            "Пароль изменён. Остальные сеансы завершены.",
            "Password changed. Your other sessions were signed out.",
        )),
        SESSION_REVOKED => Some(l.t("Сеансы обновлены.", "Active sessions updated.")),
        _ => None,
    };
    show(f, &digest, l, notice, 200)
}

fn profile_settings(
    f: &volume::Fence,
    digest: &[u8; 32],
    l: browser_discussion::Words,
    notice: Option<&str>,
    status: u16,
) -> Reply {
    (|| {
        let (db, attached) = workspace::open_acl(f, false)?;
        let Some(session) = self_auth::current(&db, digest)? else {
            return Some((303, "/login".into()));
        };
        let profile = profiles::read(&db, attached, &session.name)?;
        let repos = visible(&db, f, &session, digest)?;
        let slugs = repos
            .iter()
            .map(|name| rv_ui::Slug::from_catalog(name))
            .collect::<Option<Vec<_>>>()?;
        workspace::finish_acl(f, db, attached, false)?;
        let html = rv_ui::account::profile_settings(
            chrome(&session, &slugs, l, notice)?,
            &profile.display_name,
            &profile.bio,
            profile.version,
            workspace::ssh_account::enabled(f),
        );
        Some((status, html))
    })()
    .unwrap_or_else(unavailable)
}

fn profile_card(
    f: &volume::Fence,
    digest: &[u8; 32],
    l: browser_discussion::Words,
    name: &str,
) -> Reply {
    (|| {
        let (db, attached) = workspace::open_acl(f, false)?;
        let Some(session) = self_auth::current(&db, digest)? else {
            return Some(not_found());
        };
        if db.number(
            b"SELECT count(*) FROM main.users WHERE username=?1\0",
            &[Val::Text(name)],
        )? != 1
        {
            return Some(not_found());
        }
        let profile = profiles::read(&db, attached, name)?;
        let repos = visible(&db, f, &session, digest)?;
        let slugs = repos
            .iter()
            .map(|slug| rv_ui::Slug::from_catalog(slug))
            .collect::<Option<Vec<_>>>()?;
        let activity = profiles::activity(&db, attached, name, &repos)?;
        let views = activity
            .iter()
            .map(|event| {
                Some(rv_ui::account::Activity {
                    slug: rv_ui::Slug::from_catalog(&event.slug)?,
                    kind: event.kind,
                    number: event.number,
                    title: &event.title,
                    when: event.when,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        workspace::finish_acl(f, db, attached, false)?;
        let html = rv_ui::account::profile_card(
            chrome(&session, &slugs, l, None)?,
            name,
            &profile.display_name,
            &profile.bio,
            &views,
        );
        Some((200, html))
    })()
    .unwrap_or_else(unavailable)
}

fn profile_form(raw: &[u8]) -> Option<(String, profiles::Profile)> {
    let (mut csrf, mut version, mut display, mut bio) = (None, None, None, None);
    for pair in raw.split(|b| *b == b'&') {
        let at = pair.iter().position(|b| *b == b'=')?;
        let value = &pair[at + 1..];
        match &pair[..at] {
            b"csrf" if csrf.is_none() => csrf = Some(browser_issue::unquote(value, 43)?),
            b"version" if version.is_none() => {
                version = Some(
                    i64::try_from(copy_lease::decimal(&browser_issue::unquote(value, 19)?)?)
                        .ok()?,
                )
            }
            b"display_name" if display.is_none() => {
                display = Some(browser_issue::unquote(value, 320)?)
            }
            b"bio" if bio.is_none() => bio = Some(browser_issue::unquote(value, 1280)?),
            _ => return None,
        }
    }
    let (display_name, bio) = profiles::clean(&display?, &bio?)?;
    Some((
        csrf?,
        profiles::Profile {
            display_name,
            bio,
            version: version?,
        },
    ))
}

struct PasswordForm {
    csrf: String,
    current: Secret,
    replacement: Secret,
    confirmation: Secret,
}

fn password_form(raw: &[u8]) -> Option<PasswordForm> {
    let (mut csrf, mut current, mut replacement, mut confirmation) = (None, None, None, None);
    for pair in raw.split(|b| *b == b'&') {
        let i = pair.iter().position(|b| *b == b'=')?;
        let value = &pair[i + 1..];
        let secret = || Some(Secret(browser_issue::unquote(value, 512)?.into_bytes()));
        match &pair[..i] {
            b"csrf" if csrf.is_none() => csrf = Some(browser_issue::unquote(value, 43)?),
            b"current" if current.is_none() => current = Some(secret()?),
            b"replacement" if replacement.is_none() => replacement = Some(secret()?),
            b"confirmation" if confirmation.is_none() => confirmation = Some(secret()?),
            _ => return None,
        }
    }
    Some(PasswordForm {
        csrf: csrf?,
        current: current?,
        replacement: replacement?,
        confirmation: confirmation?,
    })
}

pub(super) fn post(
    f: &volume::Fence,
    path: &str,
    raw: Secret,
    cookies: &[&str],
    brake: &mut human_auth::Brake,
    header: &mut Option<human_auth::Header>,
) -> Reply {
    let l = browser_discussion::locale(cookies);
    let digest = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return browser_denied_lang(l),
        None => return bad_head(),
    };
    if path == workspace::ssh_account::PATH {
        return workspace::ssh_account::post(f, &digest, l, &raw.0);
    }
    if path == workspace::two_factor::PATH {
        return workspace::two_factor::post(f, &digest, l, &raw.0, brake);
    }
    if path == "/account/profile" {
        let Some((csrf, profile)) = profile_form(&raw.0) else {
            return bad_view();
        };
        return match profiles::edit(f, &digest, &csrf, &profile) {
            Some(profiles::Updated::Done) => (303, PROFILE_SAVED.into()),
            Some(profiles::Updated::Conflict) => profile_settings(
                f,
                &digest,
                l,
                Some(l.t(
                    "Профиль изменился. Проверьте текущие данные.",
                    "The profile changed. Review the current values.",
                )),
                409,
            ),
            Some(profiles::Updated::Denied) => browser_denied_lang(l),
            None => unavailable(),
        };
    }
    if path == "/account/security/password" {
        use self_auth::PasswordError::*;
        let Some(form) = password_form(&raw.0) else {
            return bad_view();
        };
        drop(raw);
        let (notice, status) = match self_auth::change_password(
            f,
            brake,
            &digest,
            &form.csrf,
            &form.current.0,
            &form.replacement.0,
            &form.confirmation.0,
        ) {
            Ok(ticket) => {
                *header = Some(human_auth::Header::Install(ticket));
                return (303, PASSWORD_CHANGED.into());
            }
            Err(Invalid) => (
                l.t(
                    "Новый пароль должен содержать не менее 12 символов.",
                    "Enter a valid password with at least 12 characters.",
                ),
                400,
            ),
            Err(Mismatch) => (
                l.t(
                    "Новые пароли не совпадают.",
                    "The new passwords do not match.",
                ),
                400,
            ),
            Err(Unchanged) => (
                l.t("Выберите другой пароль.", "Choose a different password."),
                400,
            ),
            Err(Wrong) => (
                l.t(
                    "Текущий пароль неверен.",
                    "The current password is incorrect.",
                ),
                403,
            ),
            Err(Throttled) => (
                l.t(
                    "Слишком много попыток. Повторите позже.",
                    "Too many attempts. Retry later.",
                ),
                429,
            ),
            Err(Denied) => return browser_denied_lang(l),
            Err(Busy) => return unavailable(),
        };
        return show(f, &digest, l, Some(notice), status);
    }
    let Some(fields) = frontend::fields(&raw.0) else {
        return bad_view();
    };
    let Some(csrf) = fields.get("csrf") else {
        return bad_view();
    };
    let action = match fields.get("action").map(String::as_str) {
        Some("others") if fields.len() == 2 => self_auth::Revoke::Others,
        Some("one") if fields.len() == 4 => {
            let Some(id) = fields
                .get("id")
                .and_then(|v| copy_lease::decimal(v))
                .and_then(|v| i64::try_from(v).ok())
                .filter(|v| *v > 0)
            else {
                return bad_view();
            };
            let Some(reference) = fields.get("ref").filter(|v| copy_lease::code(v.as_bytes()))
            else {
                return bad_view();
            };
            self_auth::Revoke::One { id, reference }
        }
        _ => return bad_view(),
    };
    use self_auth::Revoked;
    match self_auth::revoke(f, &digest, csrf, action) {
        Revoked::Others | Revoked::One => (303, SESSION_REVOKED.into()),
        Revoked::Current => {
            *header = Some(human_auth::Header::Clear);
            (303, "/login".into())
        }
        Revoked::Unavailable => unavailable(),
        Revoked::Denied => browser_denied_lang(l),
        Revoked::Stale => show(
            f,
            &digest,
            l,
            Some(l.t(
                "Сеанс уже изменился. Проверьте текущий список.",
                "The session changed. Check the current list.",
            )),
            409,
        ),
    }
}
