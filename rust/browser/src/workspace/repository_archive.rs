// SPDX-License-Identifier: MIT
//! Active and archived states use the same enrolled publication gate as writes.
use super::*;

const TABLE: &[u8] = b"CREATE TABLE IF NOT EXISTS ws.repository_archives (
 slug TEXT PRIMARY KEY NOT NULL, archived INTEGER NOT NULL CHECK(archived IN (0,1)),
 version INTEGER NOT NULL CHECK(version>0), actor TEXT NOT NULL, changed INTEGER NOT NULL CHECK(changed>=0)
) STRICT";

#[derive(Clone, Copy, Default)]
pub struct State {
    pub archived: bool,
    pub version: i64,
}

pub fn state(db: &Db, slug: &str) -> Option<State> {
    let exists = db.number(
        b"SELECT count(*) FROM ws.sqlite_schema WHERE name='repository_archives' AND type='table'",
        &[],
    )?;
    if exists == 0 {
        return Some(State::default());
    }
    if exists != 1 {
        return None;
    }
    let mut rows = store::query::<2>(
        db,
        "SELECT archived,version FROM ws.repository_archives WHERE slug=?1",
        &[T(slug)],
        1,
    )
    .ok()?;
    let Some([archived, version]) = rows.pop() else {
        return Some(State::default());
    };
    let archived = match archived.as_str() {
        "0" => false,
        "1" => true,
        _ => return None,
    };
    let version = version.parse().ok().filter(|n| *n > 0)?;
    Some(State { archived, version })
}

pub fn read(f: &volume::Fence, slug: &str) -> Option<State> {
    if !store::exists(f)? {
        return Some(State::default());
    }
    let db = store::open(f, false)?;
    let value = state(&db, slug)?;
    store::finish(db, f)?;
    Some(value)
}

pub fn notice(l: browser_discussion::Words) -> Reply {
    answer(
        403,
        l.t(
            "Репозиторий в архиве. Восстановите его, чтобы вносить изменения.",
            "This repository is archived. Restore it to make changes.",
        ),
    )
}

pub fn card(l: browser_discussion::Words, slug: &str, csrf: &str, current: State) -> String {
    let title = l.t("Архивирование", "Repository archive");
    let (intent, button, description) = if current.archived {
        ("restore", l.t("Восстановить репозиторий", "Restore repository"),
         l.t("Репозиторий доступен только для чтения. Восстановление снова разрешит изменения по действующим правам.",
             "The repository is read-only. Restoring it enables changes under the current access rules."))
    } else {
        ("archive", l.t("Архивировать репозиторий", "Archive repository"),
         l.t("Архивирование сохраняет содержимое и историю. Отправка Git и правки в Forge будут остановлены, пока вы не восстановите репозиторий.",
             "Archiving keeps content and history available. Git pushes and Forge changes pause until you restore the repository."))
    };
    let mut html = format!(
        "<section class=\"panel\" id=\"repository-archive\"><h2>{title}</h2><p>{description}</p>\
                            <form method=\"post\" action=\"/r/{slug}/settings/archive\">"
    );
    browser_issue::hidden(&mut html, csrf);
    let version = current.version;
    let _ = write!(html, "<input type=\"hidden\" name=\"version\" value=\"{version}\"><button class=\"btn\" name=\"action\" value=\"{intent}\">{button}</button></form></section>");
    html
}

pub fn post(f: &volume::Fence, slug: &str, raw: &[u8], cookies: &[&str]) -> Reply {
    let l = browser_discussion::locale(cookies);
    let Some(data) = frontend::fields(raw).filter(|fields| fields.len() == 3) else {
        return bad_view();
    };
    let (Some(action), Some(csrf), Some(version)) =
        (data.get("action"), data.get("csrf"), data.get("version"))
    else {
        return bad_view();
    };
    let archived = match action.as_str() {
        "archive" => true,
        "restore" => false,
        _ => return bad_view(),
    };
    let Some(version) = copy_lease::decimal(version).and_then(|n| i64::try_from(n).ok()) else {
        return bad_view();
    };
    let session = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return browser_denied_lang(l),
        None => return bad_head(),
    };
    (|| {
        // Authenticate before store::open can create the workspace file.
        let auth=Db::open(f,false)?;
        auth.check_schema(f,false)?;
        let timely=browser_issue::authenticate_write(&auth,slug,&session,csrf)?.is_some_and(|a|a.access==3);
        human_auth::finish(f,auth)?;
        if !timely {return Some(browser_denied_lang(l));}
        let db = store::open(f, true)?;
        let caller = browser_issue::authenticate_write(&db, slug, &session, csrf)?;
        let Some(actor) = caller.filter(|actor| actor.access == 3) else { return Some(browser_denied_lang(l)) };
        let current = state(&db, slug)?;
        if current.version != version || current.archived == archived {
            return Some(answer(409, l.t("Статус репозитория изменился. Обновите страницу.",
                                        "The repository status changed. Reload the page.")));
        }
        db.control(TABLE)?;
        let now = human_auth::now()?;
        db.exec(b"INSERT INTO ws.repository_archives(slug,archived,version,actor,changed) VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(slug) DO UPDATE SET archived=excluded.archived,version=excluded.version,actor=excluded.actor,changed=excluded.changed",
                &[T(slug),N(i64::from(archived)),N(version.checked_add(1)?),T(&actor.name),N(now)])?;
        db.exec(b"INSERT INTO ws.activity(slug,kind,actor,subject,detail,stamp) VALUES(?1,?2,?3,?1,'',?4)",
                &[T(slug),T(if archived { "repository.archive" } else { "repository.restore" }),T(&actor.name),N(now)])?;
        db.exec(b"DELETE FROM ws.activity WHERE slug=?1 AND id<=(SELECT id FROM ws.activity WHERE slug=?1 ORDER BY id DESC LIMIT 1 OFFSET 4096)",
                &[T(slug)])?;
        store::finish(db, f)?;
        Some((303, format!("/r/{slug}/settings#repository-archive")))
    })().unwrap_or_else(unavailable)
}
