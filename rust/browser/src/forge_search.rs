// SPDX-License-Identifier: MIT
//! Aggregate search under one publication gate and the current human session.
use super::*;
use rv_git::{json::Field, ReadError};
use rv_ui::{
    self as ui,
    forge_search::{self as view, Hit, Kind, Target},
};

const PAGE_SIZE: usize = 12;
const MAX_PAGE: usize = 1024;
const MAX_FORM: usize = 1536;
const SCAN_TIME: Duration = Duration::from_secs(7);

struct Request {
    query: String,
    repository: String,
    kind: Kind,
    page: usize,
    csrf: String,
}

impl Request {
    fn empty() -> Self {
        Self {
            query: String::new(),
            repository: String::new(),
            kind: Kind::All,
            page: 1,
            csrf: String::new(),
        }
    }

    fn form(body: &[u8]) -> Option<Self> {
        let (mut query, mut repository, mut kind, mut page, mut csrf) =
            (None, None, None, None, None);
        for field in body.split(|&v| v == b'&') {
            let at = field.iter().position(|&b| b == b'=')?;
            let value = &field[at + 1..];
            match &field[..at] {
                b"query" if query.is_none() => {
                    let raw = browser_issue::unquote(value, 256)?;
                    let word = raw.trim();
                    if !rv_git::valid_search_query(word) || raw.chars().any(char::is_control) {
                        return None;
                    }
                    query = Some(word.to_owned());
                }
                b"repository" if repository.is_none() => {
                    let name = browser_issue::unquote(value, 63)?;
                    if !name.is_empty() && ui::Slug::from_catalog(&name).is_none() {
                        return None;
                    }
                    repository = Some(name);
                }
                b"kind" if kind.is_none() => {
                    kind = Some(Kind::from_filter(str::from_utf8(value).ok()?)?)
                }
                b"page" if page.is_none() => {
                    page = Some(
                        usize::try_from(copy_lease::decimal(str::from_utf8(value).ok()?)?)
                            .ok()
                            .filter(|n| (1..=MAX_PAGE).contains(n))?,
                    );
                }
                b"csrf" if csrf.is_none() => {
                    let token = str::from_utf8(value).ok()?;
                    ui::Csrf::from_session(token)?;
                    csrf = Some(token.to_owned());
                }
                _ => return None,
            }
        }
        Some(Self {
            query: query?,
            repository: repository?,
            kind: kind?,
            page: page.unwrap_or(1),
            csrf: csrf?,
        })
    }
}

#[derive(PartialEq, Eq)]
struct Viewer {
    name: String,
    role: ui::Role,
    csrf: String,
    visible: Vec<String>,
}

fn viewer(f: &volume::Fence, digest: &[u8; 32]) -> Option<Option<Viewer>> {
    let db = Db::open(f, false)?;
    db.check_schema(f, false)?;
    let actor = match frontend::session(&db, digest)? {
        Some((name, role, csrf)) => {
            let visible = repo_create::visible(&db, f, digest, &name, &csrf)?;
            Some(Viewer {
                name,
                role,
                csrf,
                visible,
            })
        }
        None => None,
    };
    human_auth::finish(f, db)?;
    Some(actor)
}

struct Results<'a> {
    offset: usize,
    rows: Vec<Hit<'a>>,
    total: usize,
    incomplete: bool,
}

impl<'a> Results<'a> {
    fn add(&mut self, hit: Hit<'a>) {
        if (self.offset..self.offset + PAGE_SIZE).contains(&self.total) {
            self.rows.push(hit);
        }
        self.total += 1;
    }
}

fn conversations<'a>(
    f: &volume::Fence,
    digest: &[u8; 32],
    slug: &'a str,
    repo: ui::Slug<'a>,
    request: &Request,
    rows: &mut Results<'a>,
) -> Option<bool> {
    let db = Db::open(f, false)?;
    db.check_schema(f, false)?;
    let allowed = browser_issue::principal(&db, slug, digest)?.is_some();
    if allowed {
        let word = request.query.to_lowercase();
        for kind in Kind::CONVERSATIONS {
            if request.kind == Kind::All || request.kind == kind {
                repo_facts::documents(&db, slug, kind, &word, |row| {
                    rows.add(Hit {
                        repo,
                        kind,
                        title: row.title,
                        excerpt: row.excerpt,
                        target: Target::Conversation {
                            number: row.id,
                            reply: row.reply,
                        },
                    });
                })?;
            }
        }
    }
    human_auth::finish(f, db)?;
    Some(allowed)
}

fn git_matches<'a>(
    gate: &git_session::ReadGate<'_>,
    digest: &[u8; 32],
    slug: &'a str,
    repo: ui::Slug<'a>,
    request: &Request,
    mode: &str,
    until: Instant,
    rows: &mut Results<'a>,
) -> Result<(), ReadError> {
    let since = Instant::now();
    let git = git_session::Repository::under_gate(
        gate,
        slug,
        digest,
        until.saturating_duration_since(since),
    )?;
    let branches = git.branches()?;
    let Some((branch, tip)) = branches
        .iter()
        .find(|(b, _)| b == "main")
        .or_else(|| branches.first())
    else {
        return Ok(());
    };
    let args = [
        ("query", request.query.as_str()),
        ("mode", mode),
        ("branch", branch),
        ("expected_tip", tip),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), Field::Text(value.into())))
    .chain([("limit".into(), Field::Int(40))])
    .collect();
    let report = git.search_until(&args, until)?;
    rows.incomplete |= report.stop.is_some()
        || report.path_encoding > 0
        || (mode != "path" && report.oversized > 0);
    for hit in report.hits {
        let (kind, excerpt, line) = match hit.location {
            Some(m) => (Kind::Code, m.snippet, Some(m.line)),
            None => (Kind::Files, String::new(), None),
        };
        let hit = Hit {
            repo,
            kind,
            title: hit.path,
            excerpt,
            target: Target::Git {
                branch: branch.clone(),
                tip: tip.clone(),
                line,
            },
        };
        if hit.linkable() {
            rows.add(hit);
        } else {
            rows.incomplete = true;
        }
    }
    Ok(())
}

fn run(
    f: &volume::Fence,
    digest: &[u8; 32],
    request: Request,
    cookies: &[&str],
    scan: &mut repo_search::ScanGate,
) -> Option<Reply> {
    let started = Instant::now();
    let gate = git_session::ReadGate::acquire(f).ok()?;
    repo_create::ready(f)?;
    let Some(actor) = viewer(f, digest)? else {
        return Some(not_found());
    };
    let words = browser_discussion::locale(cookies);
    if !request.query.is_empty() {
        if request.csrf.len() != actor.csrf.len()
            || unsafe {
                CRYPTO_memcmp(request.csrf.as_ptr(), actor.csrf.as_ptr(), actor.csrf.len())
            } != 0
        {
            return Some(denied());
        }
        if !request.repository.is_empty() && !actor.visible.contains(&request.repository) {
            return Some(not_found());
        }
        if !scan.reserve(Instant::now()) {
            return Some(answer(
                429,
                words.t(
                    "Поиск занят. Попробуйте ещё раз.",
                    "Search is busy. Try again.",
                ),
            ));
        }
    }
    let visible = actor
        .visible
        .iter()
        .map(|s| ui::Slug::from_catalog(s))
        .collect::<Option<Vec<_>>>()?;
    let selected = ui::Slug::from_catalog(&request.repository);
    let catalogue: Vec<_> = actor
        .visible
        .iter()
        .zip(&visible)
        .filter(|(_, s)| selected.is_none_or(|v| v == **s))
        .collect();
    let mut results = Results {
        offset: (request.page - 1) * PAGE_SIZE,
        rows: Vec::new(),
        total: 0,
        incomplete: false,
    };
    let code = match request.kind {
        Kind::All => Some("all"),
        Kind::Files => Some("path"),
        Kind::Code => Some("content"),
        _ => None,
    };
    let deadline = started + SCAN_TIME;
    if !request.query.is_empty() {
        for (i, (slug, repo)) in catalogue.iter().enumerate() {
            if Instant::now() >= deadline {
                results.incomplete = true;
                break;
            }
            if code.is_none() || request.kind == Kind::All {
                match conversations(f, digest, slug, **repo, &request, &mut results) {
                    Some(true) => {}
                    Some(false) => return Some(not_found()),
                    None => results.incomplete = true,
                }
            }
            if let Some(mode) = code {
                let now = Instant::now();
                let remaining = deadline.saturating_duration_since(now);
                let share = remaining / (catalogue.len() - i) as u32;
                let until = now + share.min(Duration::from_secs(2));
                match git_matches(
                    &gate,
                    digest,
                    slug,
                    **repo,
                    &request,
                    mode,
                    until,
                    &mut results,
                ) {
                    Ok(()) => {}
                    Err(ReadError::Denied) => return Some(not_found()),
                    Err(_) => results.incomplete = true,
                }
            }
        }
    }
    let locale = if words.ru {
        ui::Locale::Ru
    } else {
        ui::Locale::En
    };
    let chrome = ui::Chrome {
        locale,
        diff_layout: Default::default(),
        visible_repos: &visible,
        query: "",
        notice: None,
        session: ui::Session {
            actor: ui::Account {
                name: &actor.name,
                role: actor.role,
            },
            csrf: ui::Csrf::from_session(&actor.csrf)?,
        },
    };
    let page = view::render(
        chrome,
        view::View {
            query: &request.query,
            kind: request.kind,
            repository: selected,
            rows: &results.rows,
            total: results.total,
            page: request.page,
            incomplete: results.incomplete,
            next: results.total > results.offset + PAGE_SIZE,
        },
    )
    .ok()?;
    match viewer(f, digest)? {
        Some(current) if current == actor => Some((200, page)),
        _ => Some(not_found()),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn route(
    stream: &mut TcpStream,
    initial: Vec<u8>,
    f: &volume::Fence,
    scan: &mut repo_search::ScanGate,
    method: &str,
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
    let request = match method {
        "GET" => {
            if !matches!(site, Some("none" | "same-origin")) {
                return untrusted();
            }
            if !initial.is_empty() || ct.is_some() || len.is_some_and(|v| v != "0") {
                return bad_head();
            }
            Request::empty()
        }
        "POST" => {
            if origin != Some(f.origin.as_str()) || site != Some("same-origin") {
                return untrusted();
            }
            if ct != Some("application/x-www-form-urlencoded") {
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
            let Some(request) =
                input_body(stream, initial, size).and_then(|body| Request::form(&body))
            else {
                return bad_view();
            };
            request
        }
        _ => return method_denied(),
    };
    let digest = match human_auth::cookie(cookies) {
        Some(Some(d)) => d,
        Some(None) => return not_found(),
        None => return bad_head(),
    };
    run(f, &digest, request, cookies, scan).unwrap_or_else(unavailable)
}
