// SPDX-License-Identifier: MIT
//! Drafts belong to an authenticated user, repository and branch and remain
//! available after a new session. The caller holds the owner's gate.
use super::*;

const TABLE:&[u8]=b"CREATE TABLE IF NOT EXISTS ws.editor_drafts (slug TEXT NOT NULL,username TEXT NOT NULL,branch TEXT NOT NULL,operation TEXT NOT NULL,path TEXT NOT NULL,expected TEXT NOT NULL,subject TEXT NOT NULL,body TEXT NOT NULL,updated INTEGER NOT NULL,PRIMARY KEY(slug,username,branch,operation,path)) WITHOUT ROWID";

#[derive(Clone)]
pub struct Draft {
    pub path: String,
    pub expected: String,
    pub subject: String,
    pub text: String,
}

pub fn load(
    f: &volume::Fence,
    slug: &str,
    username: &str,
    branch: &str,
    operation: &str,
    path: &str,
) -> Option<Option<Draft>> {
    if !store::exists(f)? {
        return Some(None);
    }
    let db = store::open(f, false)?;
    let exists = db.number(
        b"SELECT count(*) FROM ws.sqlite_schema WHERE type='table' AND name='editor_drafts'",
        &[],
    )?;
    let draft = if exists == 0 {
        None
    } else {
        let rows=store::query::<4>(&db,"SELECT path,expected,subject,body FROM ws.editor_drafts WHERE slug=?1 AND username=?2 AND branch=?3 AND operation=?4 AND (?5='' OR path=?5) ORDER BY updated DESC,path LIMIT 1",
            &[T(slug),T(username),T(branch),T(operation),T(path)],1).ok()?;
        rows.into_iter()
            .next()
            .map(|[path, expected, subject, text]| Draft {
                path,
                expected,
                subject,
                text,
            })
    };
    store::finish(db, f)?;
    Some(draft)
}

pub fn change(
    f: &volume::Fence,
    slug: &str,
    session: &[u8; 32],
    csrf: &str,
    branch: &str,
    operation: &str,
    draft: &Draft,
    remove: bool,
) -> Option<bool> {
    let db = store::open(f, true)?;
    let Some(actor) = browser_issue::authorize_write(&db, slug, session, csrf, true)? else {
        return Some(false);
    };
    db.control(TABLE)?;
    let key = [T(slug), T(&actor), T(branch), T(operation), T(&draft.path)];
    if remove {
        db.exec(b"DELETE FROM ws.editor_drafts WHERE slug=?1 AND username=?2 AND branch=?3 AND operation=?4 AND path=?5",&key)?;
    } else {
        let exists=db.number(b"SELECT count(*) FROM ws.editor_drafts WHERE slug=?1 AND username=?2 AND branch=?3 AND operation=?4 AND path=?5",&key)?==1;
        if !exists
            && (db.number(
                b"SELECT count(*) FROM ws.editor_drafts WHERE username=?1",
                &[T(&actor)],
            )? >= 16
                || db.number(b"SELECT count(*) FROM ws.editor_drafts", &[])? >= 256)
        {
            return Some(false);
        }
        db.exec(b"INSERT INTO ws.editor_drafts(slug,username,branch,operation,path,expected,subject,body,updated) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT(slug,username,branch,operation,path) DO UPDATE SET expected=excluded.expected,subject=excluded.subject,body=excluded.body,updated=excluded.updated",
            &[T(slug),T(&actor),T(branch),T(operation),T(&draft.path),T(&draft.expected),T(&draft.subject),T(&draft.text),N(human_auth::now()?)])?;
    }
    store::finish(db, f)?;
    Some(true)
}
