// SPDX-License-Identifier: MIT
//! Session-scoped, read-only browser search on the primary repository.
//! The query is POST-only. No search terms go into URLs or application logs.
use super::*;
use repo_facts::Target;
use rv_git::{
    json::{Field, Params},
    ReadError, SearchHit, SearchReport,
};
use rv_ui::{
    self as ui,
    search::{self, Hit, Results, Search},
};
use std::collections::BTreeMap;

const MAX_FORM: usize = 16 * 1024;
const INTERVAL: Duration = Duration::from_millis(800);

// The owner runs a single serial browser worker. A replacement starts with
// a full cooldown, so recycling a worker cannot buy an immediate extra scan.
// No rate state, terms or credentials need to be written into a repository.
pub(super) struct ScanGate(Instant);
impl ScanGate {
    pub fn new() -> Self {
        Self(Instant::now())
    }
    fn reserve(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.0) < INTERVAL {
            return false;
        }
        self.0 = now;
        true
    }
}

struct Request {
    target: Target,
    query: String,
    by_path: bool,
    csrf: Option<String>,
}

impl Request {
    fn open(query: &str) -> Option<Self> {
        let target = repo_facts::parse_target(query)?;
        if target.expected_tip.is_some() {
            return None;
        }
        Some(Self {
            target,
            query: String::new(),
            by_path: false,
            csrf: None,
        })
    }

    fn form(body: &[u8]) -> Option<Self> {
        if body.len() > MAX_FORM {
            return None;
        }
        let mut fields = BTreeMap::new();
        for field in body.split(|&v| v == b'&') {
            let at = field.iter().position(|&b| b == b'=')?;
            let key = str::from_utf8(&field[..at]).ok()?;
            let cap = match key {
                "csrf" => 43,
                "branch" => 192,
                "expected_tip" => 40,
                "query" => 256,
                "mode" => 7,
                "path" => 4094,
                _ => return None,
            };
            let value = browser_issue::unquote(&field[at + 1..], cap)?;
            if fields.insert(key, value).is_some() {
                return None;
            }
        }
        let csrf = fields.remove("csrf")?;
        ui::Csrf::from_session(&csrf)?;
        let branch = fields.remove("branch")?;
        let tip = fields.remove("expected_tip")?;
        let path = fields.remove("path")?;
        let query = fields.remove("query")?;
        let by_path = match fields.remove("mode")?.as_str() {
            "content" => false,
            "path" => true,
            _ => return None,
        };
        if !rv_git::hex_id(tip.as_bytes())
            || !repo_facts::valid_path(&path)
            || !rv_git::valid_branch(branch.as_bytes())
            || query.trim().is_empty()
            || query.chars().count() > 128
            || query.chars().any(char::is_control)
        {
            return None;
        }
        Some(Self {
            target: Target {
                branch,
                path,
                expected_tip: Some(tip),
            },
            query,
            by_path,
            csrf: Some(csrf),
        })
    }

    fn authorized(&self, actor: &repo_facts::Actor) -> bool {
        match self.csrf.as_deref() {
            None => self.target.expected_tip.is_none() && self.query.is_empty(),
            Some(given) => {
                given.len() == 43
                    && actor.csrf.len() == 43
                    && unsafe { CRYPTO_memcmp(given.as_ptr(), actor.csrf.as_ptr(), 43) } == 0
            }
        }
    }

    fn args(&self) -> Option<Params> {
        let tip = self.target.expected_tip.as_deref()?;
        let mode = if self.by_path { "path" } else { "content" };
        let fields = [
            ("query", self.query.as_str()),
            ("mode", mode),
            ("branch", &self.target.branch),
            ("path", &self.target.path),
            ("expected_tip", tip),
        ];
        Some(
            fields
                .into_iter()
                .map(|(key, value)| (key.into(), Field::Text(value.into())))
                .collect(),
        )
    }
}

// Git records offsets in Unicode scalars, not bytes or UTF-16 code units.
fn hit(row: &SearchHit) -> Option<Hit<'_>> {
    let (line, snippet) = match &row.location {
        None => (None, None),
        Some(m) => {
            if m.start >= m.end || m.line == 0 {
                return None;
            }
            let s = m.snippet.as_str();
            let index = |i| {
                s.char_indices()
                    .map(|(at, _)| at)
                    .chain(std::iter::once(s.len()))
                    .nth(i)
            };
            let start = index(m.start)?;
            let end = index(m.end)?;
            (Some(m.line), Some((&s[..start], &s[start..end], &s[end..])))
        }
    };
    Some(Hit {
        path: &row.path,
        line,
        snippet,
    })
}

fn render(
    actor: &repo_facts::Actor,
    slug: &str,
    locale: ui::Locale,
    branches: &[(String, String)],
    request: &Request,
    report: Option<&SearchReport>,
) -> Option<String> {
    let visible: Vec<_> = actor
        .visible
        .iter()
        .map(|s| ui::Slug::from_catalog(s))
        .collect::<Option<_>>()?;
    let slug = ui::Slug::from_catalog(slug)?;
    let csrf = ui::Csrf::from_session(&actor.csrf)?;
    let account = ui::Account {
        name: &actor.name,
        role: actor.role,
    };
    let chrome = ui::Chrome {
        locale,
        session: ui::Session {
            actor: account,
            csrf,
        },
        visible_repos: &visible,
        query: "",
        notice: None,
    };
    let features = ui::RepoFeatures {
        search: true,
        discussions: true,
        admin: actor.access == 3 && actor.role == ui::Role::Owner,
        ..Default::default()
    };
    let branch = request.target.branch.as_str();
    let repo = ui::RepoChrome {
        slug,
        active: ui::RepoTab::Search,
        features,
        detail: false,
        branch: Some(branch),
    };
    let names: Vec<_> = branches.iter().map(|(name, _)| name.as_str()).collect();
    let tip = match branches.iter().find(|(b, _)| b == branch) {
        Some((_, oid)) => Some(ui::code::Oid::from_git(oid)?),
        None => None,
    };
    let stale = request.target.moved(branches);
    let hits: Vec<_> = match report {
        Some(r) if !stale && tip.is_some() && request.target.expected_tip.is_some() => {
            r.hits.iter().map(hit).collect::<Option<_>>()?
        }
        Some(_) => return None,
        None => vec![],
    };
    let results = report.map(|r| Results {
        hits: &hits,
        stop: r.stop,
        entries: r.entries,
        text_files: r.text_files,
        binary: r.binary,
        lfs: r.lfs,
        oversized: r.oversized,
        path_encoding: r.path_encoding,
    });
    search::render(
        chrome,
        Search {
            repo,
            branches: &names,
            branch,
            tip,
            query: &request.query,
            path: &request.target.path,
            by_path: request.by_path,
            stale,
            results,
        },
    )
    .ok()
}

fn run(
    f: &volume::Fence,
    slug: &str,
    cookies: &[&str],
    gate: &mut ScanGate,
    request: Request,
) -> Reply {
    let digest = match human_auth::cookie(cookies) {
        Some(Some(d)) => d,
        Some(None) => return not_found(),
        None => return bad_head(),
    };
    let repo = match git_session::Repository::open(f, slug, &digest, Duration::from_secs(5)) {
        Ok(r) => r,
        Err(ReadError::Denied) => return not_found(),
        Err(_) => return unavailable(),
    };
    if repo_create::ready(f).is_none() {
        return unavailable();
    }
    if !request.authorized(&repo.actor) {
        return denied();
    }
    let Ok(branches) = repo.branches() else {
        return unavailable();
    };
    let stale = request.target.moved(&branches);
    if !stale
        && request.target.branch != "main"
        && !branches.iter().any(|(b, _)| b == &request.target.branch)
    {
        return not_found();
    }
    let words = browser_discussion::locale(cookies);
    let locale = if words.ru {
        ui::Locale::Ru
    } else {
        ui::Locale::En
    };
    let report = match request.args() {
        Some(args) if !stale => {
            if !gate.reserve(Instant::now()) {
                return answer(
                    429,
                    words.t(
                        "Поиск занят. Попробуйте ещё раз.",
                        "Search is busy. Try again.",
                    ),
                );
            }
            match repo.search(&args) {
                Ok(result) => Some(result),
                Err(ReadError::Invalid) => return bad_view(),
                Err(ReadError::Denied) => return not_found(),
                Err(ReadError::Stale) => {
                    return answer(
                        409,
                        words.t(
                            "Ветка изменилась. Откройте поиск заново.",
                            "The branch moved. Reopen search.",
                        ),
                    )
                }
                Err(_) => return unavailable(),
            }
        }
        _ => None,
    };
    let Some(page) = render(
        &repo.actor,
        slug,
        locale,
        &branches,
        &request,
        report.as_ref(),
    ) else {
        return unavailable();
    };
    if page.len() > repo_pages::MAX_CODE_PAGE {
        return unavailable();
    }
    match repo.authorized() {
        Some(true) => (if stale { 409 } else { 200 }, page),
        Some(false) => not_found(),
        None => unavailable(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn route(
    stream: &mut TcpStream,
    initial: Vec<u8>,
    f: &volume::Fence,
    slug: &str,
    gate: &mut ScanGate,
    method: &str,
    target: &str,
    origin: Option<&str>,
    site: Option<&str>,
    mode: Option<&str>,
    dest: Option<&str>,
    ct: Option<&str>,
    len: Option<&str>,
    cookies: &[&str],
) -> Reply {
    if mode != Some("navigate") || dest != Some("document") {
        return untrusted();
    }
    let (path, query) = target
        .split_once('?')
        .map_or((target, None), |(p, q)| (p, Some(q)));
    if path != format!("/r/{slug}/search") {
        return not_found();
    }
    let request = match method {
        "GET" => {
            if !matches!(site, Some("none" | "same-origin")) {
                return untrusted();
            }
            if !initial.is_empty() || ct.is_some() || len.is_some_and(|v| v != "0") {
                return bad_head();
            }
            Request::open(query.unwrap_or(""))
        }
        "POST" => {
            if origin != Some(f.origin.as_str()) || site != Some("same-origin") {
                return untrusted();
            }
            if query.is_some() || ct != Some("application/x-www-form-urlencoded") {
                return bad_head();
            }
            let Some(size) = len
                .and_then(copy_lease::decimal)
                .and_then(|n| usize::try_from(n).ok())
            else {
                return bad_head();
            };
            if size > MAX_FORM {
                return answer(413, "Form too large");
            }
            input_body(stream, initial, size).and_then(|raw| Request::form(&raw))
        }
        _ => return method_denied(),
    };
    let Some(request) = request else {
        return bad_view();
    };
    run(f, slug, cookies, gate, request)
}

#[cfg(test)]
#[path = "repo_search_tests.rs"]
mod tests;
