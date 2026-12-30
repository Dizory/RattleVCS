// SPDX-License-Identifier: MIT
//! Account-owned public keys. A removed registration ID is never reused.
use super::*;
use human_auth::account::{confirms, current};
use Val::Text as T;

pub(crate) const PATH: &str = "/account/ssh-keys";

pub(crate) fn enabled(f: &volume::Fence) -> bool {
    f.maintenance().is_some_and(|h| h.is_hot()) && port().is_some()
}

pub(crate) fn port() -> Option<u16> {
    std::env::var("RV_BROWSER_SSH_PORT").ok()?.parse::<u16>().ok().filter(|p| *p > 0)
}

pub(crate) fn page(f: &volume::Fence, digest: &[u8; 32], l: browser_discussion::Words) -> Reply {
    (|| {
        let (db, attached) = super::open_acl(f, false)?;
        let Some(session) = current(&db, digest)? else { return Some((303, "/login".into())); };
        let repos = account::visible(&db, f, &session, digest)?;
        let slugs = repos.iter().map(|name| rv_ui::Slug::from_catalog(name)).collect::<Option<Vec<_>>>()?;
        let rows = if attached && table(&db)? {
            store::query::<3>(&db, "SELECT id,fingerprint,label FROM ws.ssh_keys WHERE owner=?1 ORDER BY created DESC,id LIMIT 17",
                &[T(&session.name)], ssh_keys::MAX_KEYS).ok()?
        } else {
            Vec::new()
        };
        super::finish_acl(f, db, attached, false)?;
        let keys = rows.iter().map(|[id, fingerprint, label]| (ssh_keys::id(id) && ssh_keys::id(fingerprint))
            .then_some(rv_ui::account::SshKey { id, fingerprint, label })).collect::<Option<Vec<_>>>()?;
        Some((200, rv_ui::account::ssh_keys(account::chrome(&session, &slugs, l, None)?, &keys)))
    })().unwrap_or_else(unavailable)
}

pub(crate) fn post(f: &volume::Fence, digest: &[u8; 32], l: browser_discussion::Words, raw: &[u8]) -> Reply {
    let Some(fields) = frontend::fields(raw) else { return bad_view(); };
    let (Some(action), Some(csrf)) = (fields.get("action"), fields.get("csrf")) else { return bad_view(); };
    let add = match action.as_str() {
        "add" if fields.len() == 4 && fields.get("label").is_some() && fields.get("key").is_some()=>true,
        "remove" if fields.len() == 3 && fields.get("id").is_some_and(|id| ssh_keys::id(id))=>false,
        _=>return bad_view(),
    };
    (|| {
        // Check the existing session before we may create a workspace file.
        let auth = Db::open(f, false)?;
        auth.check_schema(f, false)?;
        let allowed = current(&auth, digest)?.is_some_and(|session| confirms(&session, csrf));
        human_auth::finish(f, auth)?;
        if !allowed { return Some(browser_denied_lang(l)); }

        let db = store::open(f, true)?;
        let Some(session) = current(&db, digest)?.filter(|session| confirms(session, csrf)) else {
            return Some(browser_denied_lang(l));
        };
        if add {
            let label = fields.get("label")?.trim();
            let Some(key) = fields.get("key").and_then(|input| ssh_keys::parse(input)) else {
                return Some(answer(400, l.t("Вставьте открытый ключ Ed25519.", "Enter an Ed25519 public key.")));
            };
            if label.is_empty() || label.len() > 160 || label.chars().count() > 48 || label.chars().any(char::is_control) {
                return Some(bad_view());
            }
            let fingerprint = sha(&key.blob)?.iter().map(|b| format!("{b:02x}")).collect::<String>();
            let id = sha(human_auth::new_ticket()?.text().as_bytes())?.iter().map(|b| format!("{b:02x}")).collect::<String>();
            db.control(ssh_keys::TABLE)?;
            if db.number(b"SELECT count(*) FROM ws.ssh_keys WHERE owner=?1", &[T(&session.name)])? >= ssh_keys::MAX_KEYS as i64
                || db.number(b"SELECT count(*) FROM ws.ssh_keys", &[])? >= ssh_keys::MAX_REGISTRY as i64
            {
                return Some(answer(409, l.t("Достигнут лимит ключей SSH.", "The SSH key limit has been reached.")));
            }
            db.exec(b"INSERT OR IGNORE INTO ws.ssh_keys(id,owner,fingerprint,public_key,label,created) VALUES(?1,?2,?3,?4,?5,?6)",
                &[T(&id), T(&session.name), T(&fingerprint), T(key.encoded), T(label), Val::Num(human_auth::now()?)])?;
            if db.number(b"SELECT count(*) FROM ws.ssh_keys WHERE id=?1", &[T(&id)])? != 1 {
                return Some(answer(409, l.t("Этот ключ уже зарегистрирован.", "That public key is already registered.")));
            }
        } else {
            if !table(&db)? { return Some(not_found()); }
            let id = fields.get("id")?;
            if db.number(b"SELECT count(*) FROM ws.ssh_keys WHERE owner=?1 AND id=?2", &[T(&session.name), T(id)])? != 1 {
                return Some(not_found());
            }
            db.exec(b"DELETE FROM ws.ssh_keys WHERE owner=?1 AND id=?2", &[T(&session.name), T(id)])?;
        }
        store::finish(db, f)?;
        Some((303, PATH.into()))
    })().unwrap_or_else(unavailable)
}

fn table(db: &Db) -> Option<bool> {
    match db.number(b"SELECT count(*) FROM ws.sqlite_schema WHERE name='ssh_keys' AND type='table'", &[])? {
        0 => Some(false), 1 => Some(true), _ => None,
    }
}
