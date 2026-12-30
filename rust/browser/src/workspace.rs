// SPDX-License-Identifier: MIT
//! Session-scoped Forge tools. All pages use the same enrolled repository,
//! freshness gate and final authority check as the source browser.
use super::*;
use rv_ui::{self as ui, escape as e};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use Val::{Num as N, Text as T};
mod activity;
mod actions;
#[path="../../review_gate.rs"]
mod review_gate;
mod archive;
mod code_insights;
mod dependencies;
mod deployments;
mod environments;
mod extensions;
mod integrations;
mod lfs_locks;
mod pages;
mod organizations;
mod projects;
mod pull_drafts;
mod reactions;
pub(super) use reactions::read as reaction_tallies;
mod release;
pub(super) use archive::Download;
mod store;
pub(super) mod editor_drafts;
pub(super) mod human_profile;
pub(super) mod repository_catalog;
pub(super) mod repository_archive;
pub(super) mod ssh_account;
pub(super) mod two_factor;
#[cfg(test)]
mod tests;

#[derive(Debug, PartialEq, Eq)]
enum Error {
    Io,
    Invalid,
    Conflict,
    Denied,
    Archived,
    Missing,
    Full,
}
type Result<T> = std::result::Result<T, Error>;
#[derive(Default, Debug)]
struct Fields(BTreeMap<String, String>);
impl Fields {
    fn parse(raw: &[u8]) -> Result<Self> {
        let mut f = Self::default();
        for pair in raw.split(|b| *b == b'&') {
            let p = pair.iter().position(|b| *b == b'=').ok_or(Error::Invalid)?;
            let name = str::from_utf8(&pair[..p]).map_err(|_| Error::Invalid)?;
            if name.is_empty()
                || name.len() > 32
                || !name.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
                || f.0.len() >= 24
            {
                return Err(Error::Invalid);
            }
            let limit = if name == "contents" { 16384 } else { 8192 };
            let val = browser_issue::unquote(&pair[p + 1..], limit).ok_or(Error::Invalid)?;
            if val.contains('\0') || f.0.insert(name.into(), val).is_some() {
                return Err(Error::Invalid);
            }
        }
        Ok(f)
    }
    fn take(&mut self, key: &str) -> Result<String> {
        self.0.remove(key).ok_or(Error::Invalid)
    }
    fn opt(&mut self, key: &str) -> String {
        self.0.remove(key).unwrap_or_default()
    }
    fn number(&mut self, key: &str) -> Result<i64> {
        number(&self.take(key)?)
    }
    fn id(&mut self, key: &str) -> Result<i64> {
        self.number(key)
            .and_then(|v| if v > 0 { Ok(v) } else { Err(Error::Invalid) })
    }
    fn filter(&mut self, key: &str) -> Result<i64> {
        let v = self.opt(key);
        if v.is_empty() {
            Ok(0)
        } else {
            number(&v)
        }
    }
    fn name(&mut self, key: &str, max: usize) -> Result<String> {
        field(&self.take(key)?, false)
            .filter(|s| s.chars().count() <= max)
            .ok_or(Error::Invalid)
    }
    fn done(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}
fn number(s: &str) -> Result<i64> {
    if s.len() > 10
        || s.is_empty()
        || s.len() > 1 && s.starts_with('0')
        || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Invalid);
    }
    s.parse::<i32>().map(i64::from).map_err(|_| Error::Invalid)
}
fn selected(ok: bool) -> &'static str {
    if ok {
        " selected"
    } else {
        ""
    }
}
fn option(value: &str, label: &str, active: bool) -> String {
    format!(
        r#"<option value="{}"{}>{}</option>"#,
        e(value),
        selected(active),
        e(label)
    )
}
fn hidden(key: &'static str, value: impl std::fmt::Display) -> String {
    format!(
        r#"<input type="hidden" name="{key}" value="{}">"#,
        e(&value.to_string())
    )
}
fn button(text: &str, primary: bool) -> String {
    format!(
        r#"<button class="btn{}" type="submit">{}</button>"#,
        if primary { " btn-primary" } else { "" },
        e(text)
    )
}
fn stamp(value: &str) -> String {
    value
        .parse()
        .ok()
        .and_then(ui::stamp)
        .map_or_else(String::new, |(iso, display)| {
            format!(r#"<time datetime="{iso}" title="{display} UTC">{display} UTC</time>"#)
        })
}
fn num_field(key: &'static str, value: i64) -> String {
    hidden(key, value)
}
fn heading(title: &str, actions: &str) -> String {
    format!(
        r#"<header class="ws-head"><h1>{}</h1><div class="ws-tools">{actions}</div></header>"#,
        e(title)
    )
}
fn empty(text: &str) -> String {
    format!(r#"<p class="ws-empty">{}</p>"#, e(text))
}

struct Context<'a> {
    db: &'a Db,
    slug: &'a str,
    actor: &'a repo_facts::Actor,
    writable_repos: &'a [&'a str],
    op: &'a str,
    words: browser_discussion::Words,
    now: i64,
    repo: Option<&'a git_session::Repository<'a>>,
    branches: &'a [(String, String)],
    archived: bool,
}
impl Context<'_> {
    fn t<'a>(&self, ru: &'a str, en: &'a str) -> &'a str {
        self.words.t(ru, en)
    }
    fn can_write(&self) -> bool {
        self.actor.access >= 2 && !self.archived
    }
    fn owner(&self) -> bool {
        self.actor.access == 3 && self.actor.role == ui::Role::Owner
    }
    fn base(&self) -> String {
        format!("/r/{}/{}", self.slug, self.op)
    }
    fn form(&self, act: &'static str) -> String {
        format!(
            r#"<form method="post" action="{}">{}{}"#,
            self.base(),
            hidden("csrf", &self.actor.csrf),
            hidden("action", act)
        )
    }
    fn get<const K: usize>(
        &self,
        sql: &str,
        args: &[Val],
        limit: usize,
    ) -> Result<Vec<[String; K]>> {
        store::query(self.db, sql, args, limit)
    }
    fn n(&self, sql: &str, args: &[Val]) -> Result<i64> {
        self.db.number(sql.as_bytes(), args).ok_or(Error::Io)
    }
    fn exec(&self, sql: &str, args: &[Val]) -> Result<()> {
        self.db.exec(sql.as_bytes(), args).ok_or(Error::Io)
    }
    fn change(&self, sql: &str, args: &[Val]) -> Result<()> {
        self.exec(sql, args)?;
        if store::changed(self.db) {
            Ok(())
        } else {
            Err(Error::Conflict)
        }
    }
    fn audit(&self, kind: &str, subject: &str, detail: &str) -> Result<()> {
        self.exec("INSERT INTO ws.activity(slug,kind,actor,subject,detail,stamp) VALUES(?1,?2,?3,?4,?5,?6)",
            &[T(self.slug),T(kind),T(&self.actor.name),T(subject),T(detail),N(self.now)])?;
        // A bounded per-repository activity feed, never a permission source.
        self.exec("DELETE FROM ws.activity WHERE slug=?1 AND id <= (SELECT id FROM ws.activity WHERE slug=?1 ORDER BY id DESC LIMIT 1 OFFSET 4096)",&[T(self.slug)])
    }
    fn view(&self, q: Fields, git: Option<&code_insights::BranchReport<'_>>) -> Result<(String, String)> {
        match self.op {
            "projects" => projects::view(self, q),
            "actions" | "rules" => actions::view(self, q),
            "pages" => pages::view(self,q),
            "environments" if self.actor.access >= 2 => environments::view(self, q),
            "extensions" => extensions::view(self, q),
            "dependencies" => dependencies::view(self, q),
            "lfs-locks" => lfs_locks::view(self,q),
            "security" | "webhooks" if self.owner() => integrations::view(self,q),
            "notifications" => activity::inbox(self, q),
            "insights" => activity::insights(self, q, git),
            "releases" | "packages" => release::view(self, q),
            "organizations" => organizations::view(self, q),
            _ => Err(Error::Missing),
        }
    }
    fn apply(&self, mut f: Fields) -> Result<String> {
        let act = f.take("action")?;
        if self.archived && !matches!((self.op,act.as_str()),
            ("notifications"|"organizations",_)|("security","remove-key")|("webhooks","disable"|"delete")|("extensions","remove")) {
            return Err(Error::Archived);
        }
        let location = match self.op {
            "notifications" => activity::apply(self, &act, &mut f)?,
            "actions" | "rules" if self.can_write() => actions::apply(self, &act, &mut f)?,
            "pages" if self.can_write() => pages::apply(self,&act,&mut f)?,
            "environments" if self.can_write() => environments::apply(self, &act, &mut f)?,
            "extensions" if self.owner() => extensions::apply(self, &act, &mut f)?,
            "dependencies" if self.can_write() => dependencies::apply(self,&act,&mut f)?,
            "security" | "webhooks" if self.owner() => integrations::apply(self,&act,&mut f)?,
            "projects" if self.can_write() => projects::apply(self, &act, &mut f)?,
            "lfs-locks" if self.can_write() => lfs_locks::apply(self, &act, &mut f)?,
            "pull-ready" if self.can_write() => pull_drafts::ready(self, &act, &mut f)?,
            "reactions" => reactions::apply(self, &act, &mut f)?,
            "releases" | "packages" if self.can_write() => release::apply(self, &act, &mut f)?,
            "organizations" => organizations::apply(self, &act, &mut f)?,
            _ => return Err(Error::Denied),
        };
        f.done()?;
        Ok(location)
    }
    fn error(&self, err: Error) -> (&'static str, u16) {
        match err {
            Error::Invalid => (
                self.t("Проверьте значения полей.", "Check the submitted fields."),
                400,
            ),
            Error::Conflict => (
                self.t(
                    "Запись изменилась или такое имя уже есть. Обновите страницу.",
                    "The record changed or this name is in use. Reload the page.",
                ),
                409,
            ),
            Error::Full => (
                self.t(
                    "Достигнут лимит записей.",
                    "The record limit has been reached.",
                ),
                409,
            ),
            Error::Denied => (
                self.t("Недостаточно прав.", "You do not have permission."),
                403,
            ),
            Error::Archived => (
                self.t("Репозиторий в архиве. Восстановите его, чтобы вносить изменения.",
                       "This repository is archived. Restore it to make changes."),
                403,
            ),
            Error::Missing => (self.t("Запись не найдена.", "Record not found."), 404),
            Error::Io => (
                self.t(
                    "Не удалось открыть данные репозитория.",
                    "Could not load repository data.",
                ),
                503,
            ),
        }
    }
}

// Direct account administration and team administration share one write
// transaction when organization access has been materialized.
pub(super) fn open_acl(f: &volume::Fence, write: bool) -> Option<(Db, bool)> {
    if store::exists(f)? {
        Some((store::open(f, write)?, true))
    } else {
        let db = Db::open(f, write)?;
        db.check_schema(f, write)?;
        Some((db, false))
    }
}

pub(super) fn change_direct(
    db: &Db,
    attached: bool,
    slug: &str,
    username: &str,
    level: &str,
) -> Option<bool> {
    match organizations::direct(db, attached, slug, username, level) {
        Ok(()) => Some(true),
        Err(Error::Conflict) => Some(false),
        Err(_) => None,
    }
}

pub(super) fn finish_acl(f: &volume::Fence, db: Db, attached: bool, write: bool) -> Option<()> {
    if attached {
        store::finish(db, f)
    } else {
        if write {
            human_auth::check_pages(&db)?;
        }
        human_auth::finish(f, db)
    }
}

pub(super) fn open_events(f: &volume::Fence, write: bool) -> Option<Db> {
    store::open(f, write)
}

pub(super) fn issue_project_listing(
    db: &Db, slug: &str, attached: bool, filters: ui::issue_projects::Filters,
) -> Option<ui::issue_projects::Listing> {
    projects::list_scope(db, slug, attached, filters)
}
pub(super) fn draft_numbers(db: &Db, slug: &str, attached: bool) -> Option<std::collections::BTreeSet<u32>> {
    pull_drafts::numbers(db, slug, attached)
}

/// Issue pages call this while retaining the same publication gate as their
/// collaboration snapshot. Project forms post to the existing Projects route.
pub(super) fn issue_project_panel(
    f: &volume::Fence, slug: &str, digest: &[u8; 32], actor: &repo_facts::Actor,
    words: browser_discussion::Words, issue: &repo_facts::Issue, editable: bool,
) -> Option<String> {
    let (db, attached) = open_acl(f, false)?;
    if repo_facts::actor(&db, f, slug, digest)?.as_ref() != Some(actor) {
        return None;
    }
    let context = Context {
        db: &db, slug, actor, writable_repos: &[], op: "projects", words,
        now: human_auth::now()?, repo: None, branches: &[], archived: !editable,
    };
    let panel = projects::issue_panel(
        &context, i64::from(issue.id.get()), attached, issue.state == ui::issue::State::Closed,
    ).ok()?;
    finish_acl(f, db, attached, false)?;
    Some(panel)
}

fn handle(
    f: &volume::Fence,
    slug: &str,
    op: &str,
    query: Option<&str>,
    raw: Option<&[u8]>,
    cookies: &[&str],
    delivery: &mut Delivery,
) -> Option<Reply> {
    let d = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return Some(not_found()),
        None => return Some(bad_head()),
    };
    let mut fields = match raw
        .or_else(|| query.map(str::as_bytes))
        .map(Fields::parse)
        .transpose()
    {
        Ok(v) => v.unwrap_or_default(),
        Err(_) => return Some(bad_view()),
    };
    let repo = match git_session::Repository::open(f, slug, &d, Duration::from_secs(5)) {
        Ok(r) => r,
        Err(rv_git::ReadError::Denied) => return Some(not_found()),
        Err(_) => return None,
    };
    let actor = &repo.actor;
    if op == "reactions" && !repo_collaboration::available(f, slug) {
        return Some(not_found());
    }
    if op == "pull-ready" && (slug != f.slug || !f.maintenance().is_some_and(|h| h.pr_open())) {
        return Some(not_found());
    }
    let csrf = if raw.is_some() {
        let token = fields.opt("csrf");
        if token.len() != 43
            || actor.csrf.len() != 43
            || unsafe { CRYPTO_memcmp(actor.csrf.as_ptr(), token.as_ptr(), 43) } != 0
        {
            return Some(denied());
        }
        Some(token)
    } else {
        None
    };
    let words = browser_discussion::locale(cookies);
    let loc = if words.ru {
        ui::Locale::Ru
    } else {
        ui::Locale::En
    };
    let visible = actor
        .visible
        .iter()
        .map(|s| ui::Slug::from_catalog(s))
        .collect::<Option<Vec<_>>>()?;
    let (chrome, r) =
        git_session::chrome(actor, &visible, slug, "main", loc, ui::RepoTab::Projects)?;
    let branches = if matches!(op, "releases" | "packages" | "actions" | "rules" | "pages" | "environments" | "insights" | "dependencies") {
        repo.branches().ok()?
    } else {
        Vec::new()
    };
    // The verified Git read rechecks the session with its own DB handle.
    // Finish it before opening the workspace SQLite transaction.
    let git = if op == "insights" && raw.is_none() {
        code_insights::read(&repo, &branches, &fields.opt("branch"))
    } else {
        Ok(None)
    };
    if matches!(git, Err(Error::Denied)) {
        return Some(not_found());
    }
    let db = store::open(f, raw.is_some())?;
    if repo_facts::actor(&db, f, slug, &d)?.as_ref() != Some(actor) {
        return Some(not_found());
    }
    let archived = repository_archive::state(&db, slug)?.archived;
    let mut writable_repos = Vec::new();
    for candidate in &actor.visible {
        if repo_collaboration::available(f, candidate) && !repository_archive::state(&db, candidate)?.archived {
            writable_repos.push(candidate.as_str());
        }
    }
    let ctx = Context {
        repo: Some(&repo),
        branches: &branches,
        archived,
        db: &db,
        slug,
        actor,
        writable_repos: &writable_repos,
        words,
        op,
        now: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_secs()
            .try_into()
            .ok()?,
    };
    let mut download = None;
    let result = if let Some(token) = csrf.as_deref() {
        if browser_issue::authorize_write(&db, slug, &d, token, false)?.as_deref()
            != Some(&actor.name)
        {
            return Some(denied());
        }
        ctx.apply(fields).map(|p| (303, p))
    } else if op == "archive.zip"
        || matches!(op, "releases" | "packages" | "actions" | "pages" | "environments") && fields.0.contains_key("download")
    {
        release::export(&ctx, fields).map(|file| {
            download = Some(file);
            (200, String::new())
        })
    } else {
        git.and_then(|report| ctx.view(fields, report.as_ref()))
            .map(|(title, content)| (200, ui::workspace::page(chrome, r, op, &title, &content, actor.access>=2, archived)))
    };
    let reply = match result {
        Ok(v) => v,
        Err(err) => {
            let (msg, code) = ctx.error(err);
            let back = ctx.t("Назад", "Back");
            let body = format!(
                r#"<p class="ws-warning" role="alert">{}</p><a class="btn" href="{}">{back}</a>"#,
                e(msg),
                ctx.base()
            );
            return Some((code, ui::workspace::page(chrome, r, op, msg, &body,actor.access>=2,archived)));
        }
    };
    if reply.0 == 303
        && (!reply.1.starts_with(&format!("/r/{slug}/"))
            || !reply.1.bytes().all(|b| (33..127).contains(&b)))
    {
        return None;
    }
    if repo_facts::actor(&db, f, slug, &d)?.as_ref() != Some(actor) {
        return Some(not_found());
    }
    store::finish(db, f)?;
    if let Some(export) = download {
        let file = match export.build(&repo, slug) {
            Ok(file) => file,
            Err(Error::Conflict) => {
                return Some(answer(409, "The selected revision is no longer available."))
            }
            Err(Error::Missing | Error::Invalid) => return Some(not_found()),
            Err(Error::Full) => return Some(answer(413, "Source archive is too large.")),
            Err(_) => return None,
        };
        if !repo.authorized()? {
            return Some(not_found());
        }
        *delivery = Delivery::Download(file);
        return Some(reply);
    }
    if !repo.authorized()? {
        return Some(not_found());
    }
    Some(reply)
}
pub(super) fn merge_gate(f:&volume::Fence,slug:&str,row:&repo_facts::Pull,version:u32,source:&str)->Option<Option<ui::pr::MergeGate>> {
    if !store::exists(f)?{return Some(None)}
    let db=store::open(f,false)?;
    let rule=store::query::<3>(&db,
        "SELECT r.approvals,r.check_id,coalesce(w.name,'') FROM ws.rules r LEFT JOIN ws.workflows w ON w.slug=r.slug AND w.id=r.check_id WHERE r.slug=?1 AND r.branch=?2",
        &[T(slug),T(&row.target)],1).ok()?.pop();
    let Some([approvals,check,name])=rule else{return Some(None)};
    let approvals=approvals.parse::<i64>().ok()?;
    let votes=store::query::<2>(&db,review_gate::QUERY,&[T(slug),N(i64::from(row.id.get()))],129).ok()?
        .into_iter().map(|[a,b]|(a,b)).collect::<Vec<_>>();
    let approved=review_gate::approved(&votes,version,source,&row.dst,approvals);
    let run=store::query::<2>(&db,
        "SELECT r.id,r.status FROM ws.runs r JOIN ws.workflows w ON w.id=r.workflow AND w.slug=r.slug AND w.version=r.version AND w.enabled=1
         WHERE r.slug=?1 AND r.workflow=?2 AND r.oid=?3 ORDER BY r.id DESC LIMIT 1",&[T(slug),T(&check),T(source)],1).ok()?.pop();
    let passed=check=="0"||run.as_ref().is_some_and(|r|r[1]=="success");
    let run=run.and_then(|r|r[0].parse().ok());
    store::finish(db,f)?;
    Some(Some(ui::pr::MergeGate{approvals,approved,required:(check!="0").then_some(name),run,passed}))
}
pub(super) fn route(
    f: &volume::Fence,
    slug: &str,
    op: &str,
    query: Option<&str>,
    raw: Option<&[u8]>,
    cookies: &[&str],
    delivery: &mut Delivery,
) -> Reply {
    handle(f, slug, op, query, raw, cookies, delivery).unwrap_or_else(unavailable)
}
