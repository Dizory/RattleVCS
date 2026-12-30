// SPDX-License-Identifier: MIT
//! Self-service password and session operations on the enrolled schema 6.
use super::*;
use std::fmt::Write as _;

const PRINCIPAL: &[u8] =
    b"SELECT s.id,u.username,u.role,u.session_revision,s.csrf FROM main.sessions s
 JOIN main.users u ON u.username=s.username AND u.session_revision=s.session_revision
 WHERE s.digest=?1 AND s.expires_at>?2 LIMIT 2\0";
const SESSIONS: &[u8] = b"SELECT id,digest,expires_at FROM main.sessions
 WHERE username=?1 AND session_revision=?2 AND expires_at>?3 ORDER BY expires_at DESC,id DESC LIMIT 17\0";
const PASSWORD: &[u8] =
    b"UPDATE main.users SET salt=?1,password_digest=?2,session_revision=session_revision+1
 WHERE username=?3 AND session_revision=?4 AND session_revision<9223372036854775807\0";

#[derive(PartialEq, Eq)]
pub struct Account {
    id: i64,
    pub name: String,
    pub role: rv_ui::Role,
    revision: i64,
    pub csrf: String,
}

pub fn valid_user(name: &str) -> bool {
    user(name)
}

pub fn current(db: &Db, digest: &[u8; 32]) -> Option<Option<Account>> {
    let query = db.bound(PRINCIPAL, &[B(digest), N(now()?)], true)?;
    let account = match unsafe { sqlite3_step(query.0) } {
        SQLITE_DONE => None,
        SQLITE_ROW => {
            let id = repo_collaboration::integer(query.0, 0)?;
            let name = browser_issue::text(query.0, 1, 32)?;
            let role = accounts::role(&browser_issue::text(query.0, 2, 6)?)?;
            let revision = repo_collaboration::integer(query.0, 3)?;
            let csrf = browser_issue::text(query.0, 4, 43)?;
            if id <= 0
                || !user(&name)
                || revision < 0
                || !token(&csrf)
                || unsafe { sqlite3_step(query.0) } != SQLITE_DONE
            {
                return None;
            }
            Some(Account {
                id,
                name,
                role,
                revision,
                csrf,
            })
        }
        _ => return None,
    };
    query.finish()?;
    Some(account)
}

pub fn confirms(account: &Account, given: &str) -> bool {
    let expected = account.csrf.as_bytes().try_into();
    let actual = given.as_bytes().try_into();
    matches!((expected, actual), (Ok(a), Ok(b)) if equal::<43>(a, b))
}

pub struct Session {
    pub id: i64,
    pub expires: i64,
    pub current: bool,
    pub reference: String,
}

fn session_reference(current: &[u8; 32], candidate: &[u8; 32]) -> Option<[u8; 32]> {
    // Both binary inputs are fixed-width. A row reusing an old numeric ID
    // receives a different reference, and the DB session digest stays private.
    let mut scope = Secret(b"RattleVCS account session reference v1\0".to_vec());
    scope.0.extend_from_slice(current);
    scope.0.extend_from_slice(candidate);
    sha(&scope.0)
}

pub fn sessions(db: &Db, account: &Account, digest: &[u8; 32]) -> Option<Vec<Session>> {
    let query = db.bound(
        SESSIONS,
        &[T(&account.name), N(account.revision), N(now()?)],
        true,
    )?;
    let mut rows = Vec::new();
    loop {
        match unsafe { sqlite3_step(query.0) } {
            SQLITE_DONE => break,
            SQLITE_ROW if rows.len() < MAX_SESSIONS as usize => {}
            _ => return None,
        }
        let id = repo_collaboration::integer(query.0, 0)?;
        let expires = repo_collaboration::integer(query.0, 2)?;
        let hash = exact_blob::<32>(query.0, 1)?;
        let mut reference = String::with_capacity(64);
        for byte in session_reference(digest, &hash.0)? {
            write!(&mut reference, "{byte:02x}").ok()?;
        }
        rows.push(Session {
            id,
            expires,
            current: id == account.id,
            reference,
        });
    }
    query.finish()?;
    (rows.iter().filter(|row| row.current).count() == 1).then_some(rows)
}

pub enum Revoke<'a> {
    Others,
    One { id: i64, reference: &'a str },
}

pub enum Revoked {
    Others,
    One,
    Current,
    Unavailable,
    Denied,
    Stale,
}

pub fn revoke(f: &volume::Fence, digest: &[u8; 32], csrf: &str, action: Revoke<'_>) -> Revoked {
    (|| {
        let db = Db::open(f, true)?;
        db.check_schema(f, true)?;
        let Some(account) = current(&db, digest)?.filter(|a| confirms(a, csrf)) else { return Some(Revoked::Denied) };
        let outcome = match action {
            Revoke::Others => {
                db.exec(b"DELETE FROM main.sessions WHERE username=?1 AND digest<>?2\0", &[T(&account.name), B(digest)])?;
                Revoked::Others
            }
            Revoke::One { id, reference } => {
                let listed = sessions(&db, &account, digest)?;
                let Some(session) = listed.into_iter().find(|row| row.id == id) else { return Some(Revoked::Stale) };
                let expected: &[u8; 64] = session.reference.as_bytes().try_into().ok()?;
                let Some(submitted) = reference.as_bytes().try_into().ok() else { return Some(Revoked::Stale) };
                if !equal(expected, submitted) { return Some(Revoked::Stale); }
                db.exec(b"DELETE FROM main.sessions WHERE username=?1 AND id=?2 AND session_revision=?3\0",
                        &[T(&account.name), N(id), N(account.revision)])?;
                if unsafe { sqlite3_changes(db.0) } != 1 { return None; }
                if session.current { Revoked::Current } else { Revoked::One }
            }
        };
        finish(f, db)?;
        Some(outcome)
    })().unwrap_or(Revoked::Unavailable)
}

pub enum PasswordError {
    Invalid,
    Mismatch,
    Unchanged,
    Denied,
    Wrong,
    Throttled,
    Busy,
}

pub fn change_password(
    f: &volume::Fence,
    brake: &mut Brake,
    digest: &[u8; 32],
    csrf: &str,
    previous: &[u8],
    replacement: &[u8],
    repeat: &[u8],
) -> Result<Ticket, PasswordError> {
    use PasswordError::*;
    let before = Db::open(f, false).ok_or(Busy)?;
    before.check_schema(f, false).ok_or(Busy)?;
    let session = current(&before, digest)
        .ok_or(Busy)?
        .filter(|a| confirms(a, csrf))
        .ok_or(Denied)?;
    if !valid_account_password(replacement) {
        return Err(Invalid);
    }
    if replacement != repeat {
        return Err(Mismatch);
    }
    if previous == replacement {
        return Err(Unchanged);
    }
    if !brake.permitted(&session.name) {
        return Err(Throttled);
    }
    let record = credentials(&before, &session.name)
        .ok_or(Busy)?
        .ok_or(Denied)?;
    finish(f, before).ok_or(Busy)?;
    if !password(previous) || !equal(&kdf(previous, &record.salt.0).ok_or(Busy)?.0, &record.key.0) {
        brake.failed(&session.name);
        return Err(Wrong);
    }
    let (salt, key) = password_record(replacement).ok_or(Busy)?;
    let ticket = new_ticket().ok_or(Busy)?;
    let fresh_csrf = new_ticket().ok_or(Busy)?;
    let fresh = sha(ticket.text().as_bytes()).ok_or(Busy)?;
    if equal(&fresh, digest) {
        return Err(Busy);
    }
    let db = checked_write(f, &session.name, &record).map_err(|error| match error {
        LoginError::Bad => Denied,
        _ => Busy,
    })?;
    if current(&db, digest).ok_or(Busy)?.as_ref() != Some(&session) {
        return Err(Denied);
    }
    let expires = now().and_then(|n| n.checked_add(MAX_SECONDS)).ok_or(Busy)?;
    let revision = session.revision.checked_add(1).ok_or(Busy)?;
    db.exec(
        PASSWORD,
        &[B(&salt.0), B(&key.0), T(&session.name), N(session.revision)],
    )
    .ok_or(Busy)?;
    if unsafe { sqlite3_changes(db.0) } != 1 {
        return Err(Denied);
    }
    db.exec(
        b"DELETE FROM main.sessions WHERE username=?1\0",
        &[T(&session.name)],
    )
    .ok_or(Busy)?;
    db.exec(
        INSERT,
        &[
            B(&fresh),
            T(&session.name),
            N(revision),
            T(fresh_csrf.text()),
            N(expires),
        ],
    )
    .ok_or(Busy)?;
    if unsafe { sqlite3_changes(db.0) } != 1 {
        return Err(Busy);
    }
    check_pages(&db).ok_or(Busy)?;
    finish(f, db).ok_or(Busy)?;
    Ok(ticket)
}
