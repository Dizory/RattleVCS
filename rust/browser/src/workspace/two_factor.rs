// SPDX-License-Identifier: MIT
//! Authenticator enrollment and single-use challenges under the owner's
//! existing auth and workspace transaction. No session exists between factors.
use super::*;
use browser_discussion::Words;
use human_auth::{
    account::{self as auth, Account},
    Brake, LoginError, Secret, Ticket,
};
use rv_automation::vault::{self, totp};
use rv_ui::account::two_factor::{self as screen, View};
use Val::Blob as B;
#[cfg(feature = "enrollment-qr")]
mod qr;

pub(crate) const PATH: &str = "/account/two-factor";

const TABLES: &[&[u8]] = &[
    b"CREATE TABLE IF NOT EXISTS ws.mfa (
        username TEXT PRIMARY KEY, generation TEXT NOT NULL UNIQUE,
        secret TEXT NOT NULL, setup_session BLOB NOT NULL CHECK(length(setup_session)=32),
        setup_until INTEGER NOT NULL, active INTEGER NOT NULL CHECK(active IN (0,1)),
        last_step INTEGER NOT NULL, failures INTEGER NOT NULL, blocked_until INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID",
    b"CREATE TABLE IF NOT EXISTS ws.mfa_spares (
        username TEXT NOT NULL REFERENCES mfa(username) ON DELETE CASCADE,
        digest BLOB NOT NULL CHECK(length(digest)=32), PRIMARY KEY(username,digest)
    ) STRICT, WITHOUT ROWID",
    b"CREATE TABLE IF NOT EXISTS ws.mfa_challenges (
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL REFERENCES mfa(username) ON DELETE CASCADE,
        digest BLOB NOT NULL UNIQUE CHECK(length(digest)=32),
        revision INTEGER NOT NULL, until INTEGER NOT NULL
    ) STRICT",
];

fn installed(db: &Db) -> Option<bool> {
    match db.number(b"SELECT count(*) FROM ws.sqlite_schema WHERE type='table' AND name IN ('mfa','mfa_spares','mfa_challenges')",&[])? {
        0=>Some(false),3=>Some(true),_=>None,
    }
}
pub(super) fn may_create_key(db: &Db) -> Option<bool> {
    let automation = db.number(b"SELECT (SELECT count(*) FROM ws.report_keys WHERE sealed<>'')+(SELECT count(*) FROM ws.webhooks)",&[])?;
    Some(
        automation == 0
            && (!installed(db)? || db.number(b"SELECT count(*) FROM ws.mfa", &[])? == 0),
    )
}
struct Factor {
    generation: String,
    sealed: String,
    active: bool,
    last: i64,
    failures: i64,
    blocked: i64,
}
impl Factor {
    fn get(db: &Db, name: &str) -> Option<Option<Self>> {
        if !installed(db)? {
            return Some(None);
        }
        let Some([generation,sealed,active,last,failures,blocked])=store::query(db,
            "SELECT generation,secret,active,last_step,failures,blocked_until FROM ws.mfa WHERE username=?1",&[T(name)],1).ok()?.pop() else{return Some(None)};
        Some(Some(Self {
            generation,
            sealed,
            active: match active.as_str() {
                "1" => true,
                "0" => false,
                _ => return None,
            },
            last: last.parse().ok()?,
            failures: failures.parse().ok()?,
            blocked: blocked.parse().ok()?,
        }))
    }
    fn scope(&self, name: &str) -> String {
        scope(name, &self.generation)
    }
}
fn scope(name: &str, generation: &str) -> String {
    format!("authenticator/{name}/{generation}")
}
fn remaining(db: &Db, name: &str) -> Option<i64> {
    db.number(
        b"SELECT count(*) FROM ws.mfa_spares WHERE username=?1",
        &[T(name)],
    )
}
fn clear_pending(db: &Db, name: &str) -> Option<()> {
    db.exec(
        b"DELETE FROM ws.mfa_challenges WHERE username=?1",
        &[T(name)],
    )
}
pub(crate) fn start(
    db: &Db,
    name: &str,
    revision: i64,
    time: i64,
) -> std::result::Result<Option<Ticket>, LoginError> {
    use LoginError::{Busy, Storage};
    let Some(row) = Factor::get(db, name).ok_or(Storage)?.filter(|x| x.active) else {
        return Ok(None);
    };
    if time < row.blocked {
        return Err(Busy);
    }
    let ticket = human_auth::new_ticket().ok_or(Storage)?;
    let digest = sha(ticket.text().as_bytes()).ok_or(Storage)?;
    db.exec(b"DELETE FROM ws.mfa_challenges WHERE until<=?1", &[N(time)])
        .ok_or(Storage)?;
    db.exec(
        b"INSERT INTO ws.mfa_challenges(username,digest,revision,until) VALUES(?1,?2,?3,?4)",
        &[
            T(name),
            B(&digest),
            N(revision),
            N(time.checked_add(180).ok_or(Storage)?),
        ],
    )
    .ok_or(Storage)?;
    db.exec(
        b"DELETE FROM ws.mfa_challenges WHERE id IN (SELECT id FROM ws.mfa_challenges
         WHERE username=?1 ORDER BY id DESC LIMIT -1 OFFSET 4)",
        &[T(name)],
    )
    .ok_or(Storage)?;
    Ok(Some(ticket))
}
pub(crate) enum Outcome {
    Accepted(String, i64),
    Rejected,
    Blocked,
    Expired,
}

pub(crate) fn complete(db: &Db, proof: &[u8; 32], code: &[u8], time: i64) -> Option<Outcome> {
    if !installed(db)? {
        return Some(Outcome::Expired);
    }
    let Some([name, revision]) = store::query(
        db,
        "SELECT c.username,c.revision FROM ws.mfa_challenges c
        JOIN main.users u ON c.username=u.username AND c.revision=u.session_revision
        WHERE c.digest=?1 AND c.until>?2",
        &[B(proof), N(time)],
        1,
    )
    .ok()?
    .pop() else {
        return Some(Outcome::Expired);
    };
    let Some(factor) = Factor::get(db, &name)?.filter(|x| x.active) else {
        return Some(Outcome::Expired);
    };
    let verdict = verify(db, &name, &factor, code, time)?;
    if let Some(reason) = verdict {
        return Some(reason);
    }
    clear_pending(db, &name)?;
    Some(Outcome::Accepted(name, revision.parse().ok()?))
}

fn spare_digest(factor: &Factor, code: &[u8]) -> Option<[u8; 32]> {
    let mut value = Secret(Vec::with_capacity(96));
    value.0.extend_from_slice(b"Forge recovery v1\0");
    value.0.extend_from_slice(factor.generation.as_bytes());
    value.0.push(0);
    value.0.extend_from_slice(code);
    sha(&value.0)
}
fn verify(db: &Db, name: &str, factor: &Factor, code: &[u8], time: i64) -> Option<Option<Outcome>> {
    if time < factor.blocked {
        return Some(Some(Outcome::Blocked));
    }
    let mut new_step = None;
    let mut backup = false;
    if code.len() == 6 && code.iter().all(u8::is_ascii_digit) {
        new_step = totp::verify(
            &store::directory(db).ok()?,
            &factor.scope(name),
            &factor.sealed,
            code,
            time,
            factor.last,
        )?;
    } else if factor.active && (code.len() == 35 || code.len() == 32) {
        let compact = Secret(
            code.iter()
                .copied()
                .filter(|x| *x != b'-')
                .map(|x| x.to_ascii_lowercase())
                .collect(),
        );
        if compact.0.len() == 32 && compact.0.iter().all(u8::is_ascii_hexdigit) {
            let hash = spare_digest(factor, &compact.0)?;
            db.exec(
                b"DELETE FROM ws.mfa_spares WHERE username=?1 AND digest=?2",
                &[T(name), B(&hash)],
            )?;
            backup = store::changed(db);
        }
    }
    let accepted = new_step.is_some() || backup;
    let failures = if accepted {
        0
    } else {
        factor.failures.checked_add(1)?
    };
    let blocked = failures >= 5;
    let until = if blocked { time.checked_add(300)? } else { 0 };
    db.exec(b"UPDATE ws.mfa SET last_step=?1,failures=?2,blocked_until=?3 WHERE username=?4 AND generation=?5",
        &[N(new_step.unwrap_or(factor.last)),N(if blocked{0}else{failures}),N(until),T(name),T(&factor.generation)])?;
    if !store::changed(db) {
        return None;
    }
    if blocked {
        clear_pending(db, name)?;
        return Some(Some(Outcome::Blocked));
    }
    Some((!accepted).then_some(Outcome::Rejected))
}
fn spares(db: &Db, name: &str, factor: &Factor) -> Option<Vec<String>> {
    db.exec(b"DELETE FROM ws.mfa_spares WHERE username=?1", &[T(name)])?;
    let mut codes = Vec::new();
    for _ in 0..8 {
        let raw = Secret(vault::id()?.into_bytes());
        let hash = spare_digest(factor, &raw.0)?;
        db.exec(
            b"INSERT INTO ws.mfa_spares(username,digest) VALUES(?1,?2)",
            &[T(name), B(&hash)],
        )?;
        codes.push(
            raw.0
                .chunks_exact(8)
                .map(|p| std::str::from_utf8(p).unwrap())
                .collect::<Vec<_>>()
                .join("-"),
        );
    }
    Some(codes)
}

fn render(
    db: &Db,
    f: &volume::Fence,
    session: &Account,
    digest: &[u8; 32],
    l: Words,
    notice: Option<&str>,
    view: View<'_>,
) -> Option<String> {
    let repos = account::visible(db, f, session, digest)?;
    let slugs = repos
        .iter()
        .map(|s| ui::Slug::from_catalog(s))
        .collect::<Option<Vec<_>>>()?;
    let chrome = account::chrome(session, &slugs, l, notice)?;
    Some(screen::settings(chrome, view, ssh_account::enabled(f)))
}
pub(crate) fn page(f: &volume::Fence, digest: &[u8; 32], l: Words) -> Reply {
    (|| {
        let (db, attached) = open_acl(f, false)?;
        let Some(session) = auth::current(&db, digest)? else {
            return Some((303, "/login".into()));
        };
        let active = attached && Factor::get(&db, &session.name)?.is_some_and(|x| x.active);
        let view = if active {
            View::Active(remaining(&db, &session.name)?)
        } else {
            View::Off
        };
        let body = render(&db, f, &session, digest, l, None, view)?;
        finish_acl(f, db, attached, false)?;
        Some((200, body))
    })()
    .unwrap_or_else(unavailable)
}

pub(crate) fn post(
    f: &volume::Fence,
    digest: &[u8; 32],
    l: Words,
    raw: &[u8],
    brake: &mut Brake,
) -> Reply {
    let Some(mut fields) = frontend::fields(raw) else {
        return bad_view();
    };
    let (Some(action), Some(csrf)) = (fields.remove("action"), fields.remove("csrf")) else {
        return bad_view();
    };
    let password = fields.remove("password").map(|s| Secret(s.into_bytes()));
    let code = fields.remove("otp").map(|s| Secret(s.into_bytes()));
    let request = fields.remove("request");
    let valid = match action.as_str() {
        "begin" => password.is_some() && code.is_none() && request.is_none(),
        "confirm" => password.is_none() && code.is_some() && request.is_some(),
        "rotate" | "disable" => password.is_some() && code.is_some() && request.is_none(),
        _ => false,
    };
    if !fields.is_empty() || !valid {
        return bad_view();
    }
    let apply = || -> Option<Reply> {
        let db = Db::open(f, false)?;
        db.check_schema(f, false)?;
        let allowed = |a: &Account| auth::confirms(a, &csrf);
        let Some(session) = auth::current(&db, digest)?.filter(allowed) else {
            return Some(browser_denied_lang(l));
        };
        let name = &session.name;
        if let Some(value) = password {
            match human_auth::confirm_password(&db, brake, name, &value.0) {
                Ok(()) => {}
                Err(LoginError::Bad) => {
                    return Some(answer(403, l.t("Неверный пароль.", "Incorrect password.")))
                }
                Err(LoginError::Busy) => {
                    return Some(answer(429, l.t("Повторите позже.", "Try again later.")))
                }
                Err(LoginError::Storage) => return None,
            }
        }
        human_auth::finish(f, db)?;
        let db = store::open(f, true)?;
        if auth::current(&db, digest)?.as_ref() != Some(&session) {
            return Some(browser_denied_lang(l));
        }
        let time = human_auth::now()?;
        let row = Factor::get(&db, name)?;
        let active = row.as_ref().is_some_and(|x| x.active);
        let stale = || {
            Some(answer(
                409,
                l.t(
                    "Откройте настройки заново.",
                    "Reopen the security settings.",
                ),
            ))
        };
        if action == "begin" {
            if active {
                return stale();
            }
            for q in TABLES {
                db.control(q)?
            }
            let generation = vault::id()?;
            let first = may_create_key(&db)?;
            let provision = totp::provision(
                &store::directory(&db).ok()?,
                first,
                &scope(name, &generation),
            )?;
            db.exec(
                b"DELETE FROM ws.mfa WHERE username=?1 AND active=0",
                &[T(name)],
            )?;
            db.exec(b"INSERT INTO ws.mfa(username,generation,secret,setup_session,setup_until,active,last_step,failures,blocked_until)
                VALUES(?1,?2,?3,?4,?5,0,-1,0,0)",&[T(name),T(&generation),T(&provision.sealed),B(digest),N(time.checked_add(600)?)])?;
            #[cfg(feature = "enrollment-qr")]
            let qr = qr::create(&f.origin, name, provision.display_once());
            #[cfg(not(feature = "enrollment-qr"))]
            let qr = None;
            let body = render(
                &db,
                f,
                &session,
                digest,
                l,
                None,
                View::Enroll {
                    key: Some(provision.display_once()),
                    qr,
                    request: &generation,
                },
            )?;
            store::finish(db, f)?;
            return Some((200, body));
        }
        let Some(factor) = row else { return stale() };
        if let Some(request) = &request {
            if active || request!=&factor.generation ||
                db.number(b"SELECT count(*) FROM ws.mfa WHERE username=?1 AND setup_session=?2 AND setup_until>?3",
                    &[T(name),B(digest),N(time)])?!=1 {return stale()}
        } else if !active {
            return stale();
        }
        let code = code?;
        if let Some(failure) = verify(&db, name, &factor, &code.0, time)? {
            let view = if active {
                View::Active(remaining(&db, name)?)
            } else {
                View::Enroll {
                    key: None,
                    qr: None,
                    request: &factor.generation,
                }
            };
            let (status, msg) = if matches!(failure, Outcome::Blocked) {
                (
                    429,
                    l.t(
                        "Слишком много попыток. Подождите пять минут.",
                        "Too many attempts. Wait five minutes.",
                    ),
                )
            } else {
                (
                    403,
                    l.t(
                        "Код неверен или уже использован.",
                        "Invalid or previously used code.",
                    ),
                )
            };
            let body = render(&db, f, &session, digest, l, Some(msg), view)?;
            store::finish(db, f)?;
            return Some((status, body));
        }
        clear_pending(&db, name)?;
        db.exec(
            b"DELETE FROM main.sessions WHERE username=?1 AND digest<>?2",
            &[T(name), B(digest)],
        )?;
        if action == "disable" {
            db.exec(
                b"DELETE FROM ws.mfa WHERE username=?1 AND active=1",
                &[T(name)],
            )?;
            if !store::changed(&db) {
                return None;
            }
            store::finish(db, f)?;
            return Some((303, PATH.into()));
        }
        if action == "confirm" {
            db.exec(b"UPDATE ws.mfa SET active=1,setup_session=zeroblob(32),setup_until=0 WHERE username=?1 AND active=0",&[T(name)])?;
            if !store::changed(&db) {
                return None;
            }
        }
        let codes = spares(&db, name, &factor)?;
        let body = render(&db, f, &session, digest, l, None, View::Backup(&codes))?;
        store::finish(db, f)?;
        Some((200, body))
    };
    apply().unwrap_or_else(unavailable)
}
