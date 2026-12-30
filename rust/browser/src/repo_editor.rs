// SPDX-License-Identifier: MIT
//! Browser text editor. Serve only a checked Git path and send writes to the
//! pinned owner. Drafts never authorize a stale ref update.
use super::*;
use browser_edit::{Edit, Operation, TEXT_BYTES};
use std::{collections::BTreeMap, os::unix::net::UnixDatagram};
use workspace::editor_drafts::{self, Draft};

const UNBORN: &str = "0000000000000000000000000000000000000000";

fn oid(raw: &str) -> bool {
    raw == UNBORN || rv_git::hex_id(raw.as_bytes())
}

pub(super) fn pct(raw: &str) -> String {
    let mut out = String::new();
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn location(slug: &str, branch: &str, operation: Operation, path: &str) -> String {
    let mut target = format!(
        "/r/{slug}/edit?mode={}&branch={}",
        operation.name(),
        pct(branch)
    );
    if !path.is_empty() {
        target.push_str(&format!("&path={}", pct(path)));
    }
    target
}

fn code(slug: &str, branch: &str, path: &str) -> String {
    let mut target = format!("/r/{slug}?branch={}", pct(branch));
    if !path.is_empty() {
        target.push_str(&format!("&path={}", pct(path)));
    }
    target
}

fn writer<'a>(
    f: &'a volume::Fence,
    slug: &'a str,
    session: &'a [u8; 32],
    l: browser_discussion::Words,
) -> Result<git_session::Repository<'a>, Reply> {
    if !f.maintenance().is_some_and(|h| h.active_member(slug)) {
        return Err(not_found());
    }
    let repo = git_session::Repository::open(f, slug, session, Duration::from_secs(4)).map_err(
        |error| match error {
            rv_git::ReadError::Denied => not_found(),
            _ => unavailable(),
        },
    )?;
    if repo.actor.access < 2 {
        return Err(browser_denied_lang(l));
    }
    Ok(repo)
}

fn state(
    repo: &git_session::Repository<'_>,
    branch: &str,
    operation: Operation,
    path: &str,
) -> Option<(String, Option<String>)> {
    let branches = repo.branches().ok()?;
    let tip = branches
        .iter()
        .find(|(name, _)| name == branch)
        .map(|(_, oid)| oid.clone());
    if operation == Operation::Add {
        return match tip {
            Some(tip) => Some((tip, None)),
            None if branches.is_empty() && branch == "main" => Some((UNBORN.to_owned(), None)),
            None => None,
        };
    }
    let tip = tip?;
    let text = repo_facts::editor_text(repo, branch, &tip, path);
    Some((tip, text))
}

fn input(out: &mut String, name: &str, value: &str) {
    out.push_str(&format!("<input type=\"hidden\" name=\"{name}\" value=\""));
    browser_issue::safe(out, value);
    out.push_str("\">");
}

struct Page<'a> {
    slug: &'a str,
    branch: &'a str,
    operation: Operation,
    current: &'a str,
    current_text: Option<&'a str>,
    csrf: &'a str,
}

fn render(
    l: browser_discussion::Words,
    page: Page<'_>,
    draft: &Draft,
    notice: Option<&str>,
    status: u16,
) -> Reply {
    let title = match page.operation {
        Operation::Add => l.t("Создать файл", "Create file"),
        Operation::Modify => l.t("Редактировать файл", "Edit file"),
        Operation::Delete => l.t("Удалить файл", "Delete file"),
    };
    let stale = draft.expected != page.current;
    let missing = page.operation != Operation::Add && page.current_text.is_none();
    let mut body = maintenance_pages::start(l, title);
    body.push_str(&format!(
        "<header class=\"page-heading\"><h1>{title}</h1><p><a href=\"/r/{}?branch={}\">{}</a> · ",
        page.slug,
        pct(page.branch),
        page.slug
    ));
    browser_issue::safe(&mut body, page.branch);
    body.push_str("</p></header>");
    if let Some(notice) = notice {
        body.push_str(&format!("<p role=\"status\">{notice}</p>"));
    }
    if stale {
        body.push_str(l.t("<p role=\"alert\">Ветка изменилась. Сравните черновик с текущим файлом и явно подтвердите новую базу.</p>",
                          "<p role=\"alert\">The branch moved. Compare your draft with the current file and confirm the new base.</p>"));
        body.push_str(&format!(
            "<p>{} <code>{}</code> · {} <code>{}</code></p>",
            l.t("База черновика", "Draft base"),
            &draft.expected[..12],
            l.t("Текущий коммит", "Current commit"),
            &page.current[..12]
        ));
        if let Some(text) = page.current_text {
            body.push_str(l.t(
                "<details><summary>Текущий файл</summary><pre>",
                "<details><summary>Current file</summary><pre>",
            ));
            browser_issue::safe(&mut body, text);
            body.push_str("</pre></details>");
        }
    }
    if missing {
        body.push_str(l.t(
            "<p role=\"alert\">Файл удалён или больше недоступен для веб-редактирования.</p>",
            "<p role=\"alert\">The file was removed or can no longer be edited in the browser.</p>",
        ));
    }
    if page.operation == Operation::Delete {
        body.push_str(l.t("<p>Запись коммита удалит этот путь из выбранной ветки. Предыдущая версия доступна в истории.</p>",
                          "<p>Committing removes this path from the selected branch. The previous version stays in the history.</p>"));
    }
    body.push_str(&format!(
        "<form id=\"file-editor\" class=\"panel\" method=\"post\" action=\"/r/{}/edit\">",
        page.slug
    ));
    input(&mut body, "csrf", page.csrf);
    input(&mut body, "mode", page.operation.name());
    input(&mut body, "branch", page.branch);
    input(&mut body, "expected", &draft.expected);
    input(&mut body, "shown", page.current);
    if page.operation == Operation::Add {
        body.push_str(&format!(
            "<label>{}<input type=\"text\" maxlength=\"1024\" required name=\"path\" value=\"",
            l.t("Путь файла", "File path")
        ));
        browser_issue::safe(&mut body, &draft.path);
        body.push_str("\"></label>");
    } else {
        input(&mut body, "path", &draft.path);
        body.push_str("<p><code>");
        browser_issue::safe(&mut body, &draft.path);
        body.push_str("</code></p>");
    }
    if page.operation != Operation::Delete {
        body.push_str(&format!("<label>{}<textarea name=\"text\" rows=\"16\" maxlength=\"8192\" spellcheck=\"false\">\n",l.t("Содержимое","Contents")));
        browser_issue::safe(&mut body, &draft.text);
        body.push_str("</textarea></label>");
    } else {
        input(&mut body, "text", "");
    }
    body.push_str(&format!(
        "<label>{}<input type=\"text\" maxlength=\"128\" name=\"subject\" value=\"",
        l.t("Сообщение коммита", "Commit message")
    ));
    browser_issue::safe(&mut body, &draft.subject);
    body.push_str("\"></label><div class=\"editor-actions\">");
    if stale && !missing {
        body.push_str(l.t("<button name=\"act\" value=\"review\" class=\"btn btn-primary\">Использовать текущий коммит</button>",
                          "<button name=\"act\" value=\"review\" class=\"btn btn-primary\">Use current commit</button>"));
    } else if !missing {
        body.push_str(l.t("<button name=\"act\" value=\"commit\" class=\"btn btn-primary\">Записать коммит</button>",
                          "<button name=\"act\" value=\"commit\" class=\"btn btn-primary\">Commit change</button>"));
    }
    if page.operation != Operation::Delete {
        body.push_str(l.t("<button name=\"act\" value=\"save\" class=\"btn\">Сохранить черновик</button><button name=\"act\" value=\"discard\" class=\"btn\">Удалить черновик</button>",
                          "<button name=\"act\" value=\"save\" class=\"btn\">Save draft</button><button name=\"act\" value=\"discard\" class=\"btn\">Discard draft</button>"));
    }
    body.push_str("</div></form>");
    maintenance_pages::end(&mut body);
    (status, body)
}

pub(super) fn page(f: &volume::Fence, slug: &str, query: &str, cookies: &[&str]) -> Reply {
    let l = browser_discussion::locale(cookies);
    let Some(fields) = frontend::fields(query.as_bytes()).filter(|v| matches!(v.len(), 2 | 3))
    else {
        return bad_view();
    };
    let Some(operation) = fields.get("mode").and_then(|mode| Operation::parse(mode)) else {
        return bad_view();
    };
    let Some(branch) = fields
        .get("branch")
        .filter(|branch| rv_git::valid_branch(branch.as_bytes()))
    else {
        return bad_view();
    };
    let path = fields.get("path").map(String::as_str).unwrap_or("");
    if fields.len() == 3 && !fields.contains_key("path")
        || !rv_git::valid_edit_path(path) && !(path.is_empty() && operation == Operation::Add)
    {
        return bad_view();
    }
    let digest = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return not_found(),
        None => return bad_head(),
    };
    let repo = match writer(f, slug, &digest, l) {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    let Some((current, current_text)) = state(&repo, branch, operation, path) else {
        return not_found();
    };
    let stored = if operation == Operation::Delete {
        None
    } else {
        match editor_drafts::load(f, slug, &repo.actor.name, branch, operation.name(), path) {
            Some(v) => v,
            None => return unavailable(),
        }
    };
    if operation != Operation::Add && current_text.is_none() && stored.is_none() {
        return not_found();
    }
    let notice = stored.as_ref().map(|_| {
        l.t(
            "Сохранённый черновик восстановлен.",
            "Saved draft restored.",
        )
    });
    let draft = stored.unwrap_or_else(|| Draft {
        path: path.to_owned(),
        expected: current.clone(),
        subject: String::new(),
        text: current_text.clone().unwrap_or_default(),
    });
    if !oid(&draft.expected)
        || !rv_git::editable_text(&draft.text)
        || draft.subject.len() > 512
        || (!draft.path.is_empty() && !rv_git::valid_edit_path(&draft.path))
    {
        return unavailable();
    }
    let html = render(
        l,
        Page {
            slug,
            branch,
            operation,
            current: &current,
            current_text: current_text.as_deref(),
            csrf: &repo.actor.csrf,
        },
        &draft,
        notice,
        200,
    );
    match repo.authorized() {
        Some(true) => html,
        Some(false) => browser_denied_lang(l),
        None => unavailable(),
    }
}

fn fields(raw: &[u8]) -> Option<BTreeMap<&str, String>> {
    let mut result = BTreeMap::new();
    for field in raw.split(|&byte| byte == b'&') {
        let at = field.iter().position(|&byte| byte == b'=')?;
        let name = str::from_utf8(&field[..at]).ok()?;
        let limit = match name {
            "csrf" => 43,
            "mode" => 6,
            "branch" => 192,
            "expected" | "shown" => 40,
            "path" => 1024,
            "subject" => 512,
            "text" => TEXT_BYTES * 2,
            "act" => 7,
            _ => return None,
        };
        let value = browser_issue::unquote(&field[at + 1..], limit)?;
        if result.insert(name, value).is_some() {
            return None;
        }
    }
    (result.len() == 9).then_some(result)
}

pub(super) fn post(
    socket: &UnixDatagram,
    f: &volume::Fence,
    slug: &str,
    raw: &[u8],
    cookies: &[&str],
) -> Reply {
    use browser_branch::Outcome;
    let l = browser_discussion::locale(cookies);
    let Some(data) = fields(raw) else {
        return bad_view();
    };
    let Some(operation) = Operation::parse(&data["mode"]) else {
        return bad_view();
    };
    let (branch, csrf, shown, act) = (
        &data["branch"],
        &data["csrf"],
        &data["shown"],
        data["act"].as_str(),
    );
    let mut draft = Draft {
        path: data["path"].clone(),
        expected: data["expected"].clone(),
        subject: data["subject"].clone(),
        text: data["text"].replace("\r\n", "\n").replace('\r', "\n"),
    };
    if !rv_git::valid_branch(branch.as_bytes())
        || !rv_git::valid_edit_path(&draft.path)
        || !oid(shown)
        || !oid(&draft.expected)
        || !rv_git::editable_text(&draft.text)
        || operation == Operation::Delete && !draft.text.is_empty()
        || !matches!(act, "commit" | "save" | "discard" | "review")
    {
        return bad_view();
    }
    let digest = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return not_found(),
        None => return bad_head(),
    };
    let Some(h) = f.maintenance() else {
        return unavailable();
    };
    let repo = match writer(f, slug, &digest, l) {
        Ok(value) => value,
        Err(reply) => return reply,
    };
    if !repo_pull_open::csrf_matches(&repo.actor, csrf) {
        return browser_denied_lang(l);
    }
    let Some(archive) = workspace::repository_archive::read(f, slug) else { return unavailable() };
    if archive.archived {
        return workspace::repository_archive::notice(l);
    }
    let Some((current, current_text)) = state(&repo, branch, operation, &draft.path) else {
        return not_found();
    };
    let page = Page {
        slug,
        branch,
        operation,
        current: &current,
        current_text: current_text.as_deref(),
        csrf,
    };
    let track = l.t(
        "Проверьте текущий коммит перед публикацией изменений.",
        "Check the current commit before publishing your changes.",
    );
    if matches!(act, "commit" | "review") && operation != Operation::Add && current_text.is_none() {
        return render(l, page, &draft, None, 409);
    }
    if act == "review" {
        if shown != &current {
            return render(l, page, &draft, Some(track), 409);
        }
        draft.expected = current.clone();
        if operation == Operation::Delete {
            return render(l, page, &draft, None, 200);
        }
    }
    if act != "commit" {
        if operation == Operation::Delete {
            return bad_view();
        }
        return match editor_drafts::change(
            f,
            slug,
            &digest,
            csrf,
            branch,
            operation.name(),
            &draft,
            act == "discard",
        ) {
            Some(true) => (303, location(slug, branch, operation, &draft.path)),
            Some(false) => render(
                l,
                page,
                &draft,
                Some(l.t(
                    "Черновик недоступен или достигнут лимит.",
                    "The draft is unavailable or the draft limit was reached.",
                )),
                409,
            ),
            None => unavailable(),
        };
    }
    if draft.expected != current || shown != &current {
        return render(l, page, &draft, Some(track), 409);
    }
    if !rv_git::valid_edit_message(&draft.subject, "") {
        return render(
            l,
            page,
            &draft,
            Some(l.t("Введите сообщение коммита.", "Enter a commit message.")),
            400,
        );
    }
    let request = Edit {
        session: browser_pr::Session {
            digest: &digest,
            username: &repo.actor.name,
            csrf,
        },
        slug,
        branch,
        expected: &draft.expected,
        operation,
        path: &draft.path,
        subject: &draft.subject,
        text: &draft.text,
    };
    let Some(mut wire) = request.encode() else {
        return bad_view();
    };
    drop(repo);
    let outcome =
        repo_pull_open::exchange_reply(socket, &wire, || h.owner_alive(), Outcome::decode);
    wire.fill(0);
    match outcome {
        Some(Outcome::Created) => (
            303,
            code(
                slug,
                branch,
                if operation == Operation::Delete {
                    ""
                } else {
                    &draft.path
                },
            ),
        ),
        Some(Outcome::Conflict) => render(
            l,
            page,
            &draft,
            Some(l.t(
                "Изменение не записано. Проверьте путь, содержимое и текущую версию.",
                "Check the file path, contents, and current revision before committing.",
            )),
            409,
        ),
        Some(Outcome::Denied) => render(
            l,
            page,
            &draft,
            Some(l.t(
                "Проверьте права на запись и правила ветки.",
                "Check your write access and branch rules.",
            )),
            403,
        ),
        _ => unavailable(),
    }
}
