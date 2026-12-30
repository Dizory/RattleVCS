// SPDX-License-Identifier: MIT
//! Browser collaboration forms inside the existing owner publication gate.
use super::*;
use browser_issue::Account;
use owned_fd::Collaboration as Route;
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Error {
    Archived,
    Invalid,
    Denied,
    Missing,
    Conflict,
    Full,
    Unavailable,
}

pub(super) type Result<T> = std::result::Result<T, Error>;

pub(super) struct Fields(BTreeMap<&'static str, String>);

impl Fields {
    fn parse(raw: &[u8]) -> Option<Self> {
        let mut fields = BTreeMap::new();
        for pair in raw.split(|b| *b == b'&') {
            let i = pair.iter().position(|b| *b == b'=')?;
            let (name, cap) = match &pair[..i] {
                b"slug" => ("slug", 63),
                b"csrf" => ("csrf", 43),
                b"id" => ("id", 10),
                b"parent" => ("parent", 10),
                b"reply" => ("reply", 10),
                b"category" => ("category", 10),
                b"kind" => ("kind", 10),
                b"title" => ("title", 240),
                b"name" => ("name", 240),
                b"reason" => ("reason", 240),
                b"description" => ("description", 4096),
                b"body" => ("body", 4096),
                b"version" => ("version", 64),
                _ => return None,
            };
            if fields.insert(name, browser_issue::unquote(&pair[i + 1..], cap)?).is_some() {
                return None;
            }
        }
        Some(Self(fields))
    }

    pub fn take(&mut self, name: &'static str) -> Result<String> {
        self.0.remove(name).ok_or(Error::Invalid)
    }

    pub fn number(&mut self, name: &'static str) -> Result<i64> {
        Self::id(&self.take(name)?)
    }

    pub fn parent(&mut self) -> Result<Option<i64>> {
        self.0.remove("parent").map(|raw| Self::id(&raw)).transpose()
    }

    pub fn version(&mut self) -> Result<String> {
        let version = self.take("version")?;
        if version.len() != 64 || !version.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')) {
            return Err(Error::Invalid);
        }
        Ok(version)
    }

    pub fn id(raw: &str) -> Result<i64> {
        if raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Invalid);
        }
        let n = raw.parse::<i64>().map_err(|_| Error::Invalid)?;
        (1..=i64::from(i32::MAX)).contains(&n).then_some(n).ok_or(Error::Invalid)
    }

    pub fn title(&mut self, name: &'static str) -> Result<String> {
        field(&self.take(name)?, false).ok_or(Error::Invalid)
    }

    pub fn reason(&mut self) -> Result<String> {
        let text = self.take("reason")?;
        if text.chars().all(separator) {
            Ok(String::new())
        } else {
            field(&text, false).ok_or(Error::Invalid)
        }
    }

    pub fn body(&mut self, name: &'static str, cap: usize, required: bool) -> Result<String> {
        let raw = self.take(name)?;
        if raw.len() > cap || (required && raw.chars().all(|c| separator(c) || matches!(c, '\t' | '\r' | '\n'))) {
            return Err(Error::Invalid);
        }
        field(&raw, true).ok_or(Error::Invalid)
    }

    fn exact(&self, route: Route) -> bool {
        let required: &[&str] = match route {
            Route::IssueCreate => &["title", "description"],
            Route::IssueComment => &["id", "body"],
            Route::IssueClose | Route::IssueReopen => &["id"],
            Route::IssueEdit => &["id", "version", "title", "description"],
            Route::IssueCommentEdit | Route::DiscussionReplyEdit => &["id", "reply", "version", "body"],
            Route::DiscussionCategory => &["name", "kind"],
            Route::DiscussionCreate => &["category", "title", "body"],
            Route::DiscussionReply => &["id", "body"],
            Route::DiscussionAnswer => &["id", "reply"],
            Route::DiscussionLock | Route::DiscussionUnlock | Route::DiscussionHideTopic => &["id", "reason"],
            Route::DiscussionHideReply => &["id", "reply", "reason"],
            Route::DiscussionEdit => &["id", "version", "title", "body"],
        };
        let nested = route == Route::DiscussionReply && self.0.contains_key("parent");
        self.0.len() == required.len() + usize::from(nested) && required.iter().all(|key| self.0.contains_key(key))
    }
}

pub(super) struct Transaction<'a> {
    pub db: &'a Db,
    pub slug: &'a str,
    pub actor: &'a Account,
    pub now: i64,
}

impl Transaction<'_> {
    pub fn role(&self, minimum: u8) -> Result<()> {
        (self.actor.access >= minimum).then_some(()).ok_or(Error::Denied)
    }

    pub fn edits(&self, author: &str) -> Result<()> {
        (self.actor.access == 3 || self.actor.name == author).then_some(()).ok_or(Error::Denied)
    }

    pub fn number(&self, sql: &[u8], args: &[Val<'_>]) -> Result<i64> {
        self.db.number(sql, args).ok_or(Error::Unavailable)
    }

    pub fn run(&self, sql: &[u8], args: &[Val<'_>]) -> Result<()> {
        self.db.exec(sql, args).ok_or(Error::Unavailable)
    }

    pub fn row<T>(&self, sql: &[u8], args: &[Val<'_>], read: impl FnOnce(Statement) -> Option<T>) -> Result<T> {
        let s = self.db.bound(sql, args, true).ok_or(Error::Unavailable)?;
        let rc = unsafe { sqlite3_step(s.0) };
        if rc == SQLITE_DONE {
            return Err(Error::Missing);
        }
        if rc != SQLITE_ROW {
            return Err(Error::Unavailable);
        }
        let value = read(s.0).ok_or(Error::Unavailable)?;
        if unsafe { sqlite3_step(s.0) } != SQLITE_DONE {
            return Err(Error::Unavailable);
        }
        s.finish().ok_or(Error::Unavailable)?;
        Ok(value)
    }

    pub fn publish(&self, event: HumanEvent) -> Result<()> {
        if publish(self.db, self.slug, &self.actor.name, self.now, event).ok_or(Error::Unavailable)? {
            Ok(())
        } else {
            Err(Error::Full)
        }
    }
}

pub(super) fn integer(s: Statement, index: i32) -> Option<i64> {
    unsafe { (sqlite3_column_type(s, index) == SQLITE_INTEGER).then(|| sqlite3_column_int64(s, index)) }
}

pub(super) fn edit_version(title: &str, body: &str) -> Option<String> {
    use std::fmt::Write as _;
    let mut input = Vec::with_capacity(title.len() + 1 + body.len());
    input.extend_from_slice(title.as_bytes());
    input.push(0);
    input.extend_from_slice(body.as_bytes());
    let mut output = String::with_capacity(64);
    for byte in sha(&input)? {
        write!(&mut output, "{byte:02x}").ok()?;
    }
    Some(output)
}

pub(super) fn check_version(expected: &str, title: &str, body: &str) -> Result<()> {
    if edit_version(title, body).ok_or(Error::Unavailable)? == expected {
        Ok(())
    } else {
        Err(Error::Conflict)
    }
}

pub(super) fn location(slug: &str, section: &str, topic: i64, anchor: &str, reply: i64) -> String {
    let after = if reply > repo_facts::PAGE as i64 {
        format!("?after={}", reply - 1)
    } else {
        String::new()
    };
    format!("/r/{slug}/{section}/{topic}{after}#{anchor}-{reply}")
}

pub(super) fn available(f: &volume::Fence, slug: &str) -> bool {
    f.maintenance().is_some_and(|h| {
        h.is_hot() && if slug == f.slug {
            h.agent_grants(slug).is_some()
        } else {
            h.active_member(slug)
        }
    })
}

fn apply(f: &volume::Fence, slug: &str, session: &[u8; 32], csrf: &str, route: Route, fields: &mut Fields) -> Result<String> {
    let h = f.maintenance().ok_or(Error::Unavailable)?;
    let _gate = h.hot_gate().ok_or(Error::Unavailable)?.ok_or(Error::Denied)?;
    if !available(f, slug) {
        return Err(Error::Missing);
    }
    let archived=workspace::repository_archive::read(f,slug).ok_or(Error::Unavailable)?.archived;
    let db = Db::open(f, true).ok_or(Error::Unavailable)?;
    db.check_schema(f, true).ok_or(Error::Unavailable)?;
    let actor = browser_issue::authenticate_write(&db, slug, session, csrf)
        .ok_or(Error::Unavailable)?.ok_or(Error::Denied)?;
    if archived { return Err(Error::Archived); }
    let catalog = repo_create::registered(&db).ok_or(Error::Unavailable)?;
    repo_create::census(h, &catalog, None, false).ok_or(Error::Unavailable)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()
        .and_then(|d| d.as_secs().try_into().ok()).ok_or(Error::Unavailable)?;
    let tx = Transaction { db: &db, slug, actor: &actor, now };
    let location = match route {
        Route::IssueCreate | Route::IssueComment | Route::IssueClose | Route::IssueReopen |
        Route::IssueEdit | Route::IssueCommentEdit => browser_issue_write::apply(&tx, route, fields),
        _ => browser_discussion_write::apply(&tx, route, fields),
    }?;
    let pages = tx.number(b"PRAGMA main.page_count\0", &[])?;
    let size = tx.number(b"PRAGMA main.page_size\0", &[])?;
    if pages <= 0 || !(512..=65536).contains(&size) || pages.checked_mul(size).ok_or(Error::Unavailable)? > 64 * 1024 * 1024 {
        return Err(Error::Unavailable);
    }
    db.identity(f).ok_or(Error::Unavailable)?;
    db.control(b"COMMIT\0").ok_or(Error::Unavailable)?;
    db.close().ok_or(Error::Unavailable)?;
    f.live().ok_or(Error::Unavailable)?;
    Ok(location)
}

pub(super) fn post(f: &volume::Fence, slug: &str, route: Route, raw: &[u8], cookies: &[&str]) -> Reply {
    let l = browser_discussion::locale(cookies);
    let Some(mut fields) = Fields::parse(raw) else { return bad_head() };
    if !fields.take("slug").is_ok_and(|scope| scope == slug) {
        return bad_head();
    }
    let Ok(csrf) = fields.take("csrf") else { return bad_head() };
    if !fields.exact(route) {
        return bad_head();
    }
    let session = match human_auth::cookie(cookies) {
        Some(Some(session)) => session,
        Some(None) => return browser_denied_lang(l),
        None => return bad_head(),
    };
    match apply(f, slug, &session, &csrf, route, &mut fields) {
        Ok(url) => (303, url),
        Err(Error::Invalid) => answer(400, l.t("Проверьте поля и длину текста.", "Check the form fields and text length.")),
        Err(Error::Denied) => browser_denied_lang(l),
        Err(Error::Archived) => workspace::repository_archive::notice(l),
        Err(Error::Missing) => not_found(),
        Err(Error::Conflict) => answer(409, l.t("Запись изменилась или действие недоступно. Обновите страницу.", "The record changed or does not allow this action. Reload the page.")),
        Err(Error::Full) => answer(409, l.t("Достигнут предел записей. Обратитесь к владельцу.", "The record limit was reached. Contact the owner.")),
        Err(Error::Unavailable) => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_reject_duplicates_unexpected_fields_and_noncanonical_ids() {
        assert!(Fields::parse(b"id=7&id=9").is_none());
        assert!(Fields::parse(b"actor=owner").is_none());
        assert!(Fields::parse(b"body=%ff").is_none());
        assert_eq!(Fields::id("2147483647"), Ok(2147483647));
        for invalid in ["", "01", "0", "2147483648", "+1", "-1", " 1", "１"] {
            assert_eq!(Fields::id(invalid), Err(Error::Invalid));
        }
        let mut fields = Fields::parse(b"id=4&body=first%0D%0Asecond").unwrap();
        assert!(fields.exact(Route::IssueComment));
        assert!(!fields.exact(Route::IssueClose));
        let nested = Fields::parse(b"id=4&body=first&parent=3").unwrap();
        assert!(nested.exact(Route::DiscussionReply));
        assert!(!nested.exact(Route::IssueComment));
        assert_eq!(fields.number("id"), Ok(4));
        assert_eq!(fields.body("body", 2048, true).as_deref(), Ok("first\nsecond"));
        let mut fields = Fields::parse(b"description=+&body=+%0A+").unwrap();
        assert!(fields.body("description", 4096, false).is_ok());
        assert_eq!(fields.body("body", 2048, true), Err(Error::Invalid));
    }

    #[test]
    fn stale_edit_and_deep_reply_redirect() {
        let token = edit_version("title", "body").unwrap();
        assert_eq!(check_version(&token, "title", "body"), Ok(()));
        assert_eq!(check_version(&token, "title", "updated"), Err(Error::Conflict));
        assert_ne!(edit_version("titleb", "ody"), Some(token));
        assert_eq!(location("demo", "issues", 1, "issue-comment", 20), "/r/demo/issues/1#issue-comment-20");
        assert_eq!(location("demo", "discussions", 7, "discussion-reply", 21), "/r/demo/discussions/7?after=20#discussion-reply-21");
    }

    #[test]
    fn write_authority_checks_the_exact_repository_and_current_session_revision() {
        let mut raw = ptr::null_mut();
        assert_eq!(unsafe { sqlite3_open_v2(b":memory:\0".as_ptr(), &mut raw, OPEN_READWRITE | 4, ptr::null()) }, SQLITE_OK);
        let db = Db(raw, Box::new(Instant::now() + Duration::from_secs(2)));
        for sql in [
            b"CREATE TABLE users(username TEXT,role TEXT,session_revision INTEGER)\0".as_slice(),
            b"CREATE TABLE repositories(slug TEXT)\0",
            b"CREATE TABLE sessions(username TEXT,session_revision INTEGER,csrf TEXT,digest BLOB,expires_at INTEGER)\0",
            b"CREATE TABLE repo_grants(username TEXT,slug TEXT,level TEXT)\0",
            b"INSERT INTO users VALUES('writer','writer',0)\0",
            b"INSERT INTO repositories VALUES('sample'),('other')\0",
            b"INSERT INTO repo_grants VALUES('writer','sample','contributor'),('writer','other','viewer')\0",
        ] {
            db.control(sql).unwrap();
        }
        let digest = [7u8; 32];
        let csrf = "t".repeat(43);
        db.exec(b"INSERT INTO sessions VALUES('writer',0,?1,?2,9223372036854775807)\0",
            &[Val::Text(&csrf), Val::Blob(&digest)]).unwrap();
        let authority = |slug: &str, token: &str| browser_issue::authenticate_write(&db, slug, &digest, token)
            .unwrap().map(|account| account.access);
        assert_eq!(authority("sample", &csrf), Some(2));
        assert_eq!(authority("other", &csrf), Some(1));
        assert_eq!(authority("sample", &"U".repeat(43)), None);
        db.control(b"DELETE FROM repo_grants WHERE slug='sample'\0").unwrap();
        assert_eq!(authority("sample", &csrf), None);
        assert_eq!(authority("other", &csrf), Some(1));
        db.control(b"UPDATE users SET session_revision=1\0").unwrap();
        assert_eq!(authority("other", &csrf), None);
    }
}
