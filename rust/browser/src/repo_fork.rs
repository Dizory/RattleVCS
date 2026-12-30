// SPDX-License-Identifier: MIT
//! Initialize an empty private repository with a branch history or a tree.
use super::*;
use browser_fork::CopyKind;
use std::os::unix::net::UnixDatagram;

fn viewer<'a>(
    f: &'a volume::Fence,
    source: &'a str,
    session: &'a [u8; 32],
    l: browser_discussion::Words,
) -> Result<git_session::Repository<'a>, Reply> {
    let repo = git_session::Repository::open(f, source, session, Duration::from_secs(4)).map_err(
        |error| match error {
            rv_git::ReadError::Denied => browser_denied_lang(l),
            _ => unavailable(),
        },
    )?;
    if repo.actor.access != 3 {
        return Err(browser_denied_lang(l));
    }
    Ok(repo)
}

pub(super) fn page(f: &volume::Fence, source: &str, kind: CopyKind, cookies: &[&str]) -> Reply {
    let l = browser_discussion::locale(cookies);
    let Some(h) = f.maintenance().filter(|h| h.active_member(source)) else {
        return not_found();
    };
    let session = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return browser_denied_lang(l),
        None => return bad_head(),
    };
    let repo = match viewer(f, source, &session, l) {
        Ok(v) => v,
        Err(reply) => return reply,
    };
    let Ok(branches) = repo.branches() else {
        return unavailable();
    };
    let destinations = repo
        .actor
        .visible
        .iter()
        .filter(|slug| slug.as_str() != source && h.fork_destination(slug))
        .collect::<Vec<_>>();
    let title = match kind {
        CopyKind::Fork => l.t("Создать форк", "Fork repository"),
        CopyKind::Template => l.t("Создать из шаблона", "Use repository template"),
    };
    let mut body = maintenance_pages::start(l, title);
    body.push_str(&format!("<header class=\"page-heading\"><h1>{title}</h1><p><a href=\"/r/{source}\">{source}</a></p></header>"));
    if branches.is_empty() {
        body.push_str(l.t(
            "<p>Сначала отправьте коммит в исходный репозиторий.</p>",
            "<p>Push a commit to the source repository first.</p>",
        ));
    } else if destinations.is_empty() {
        body.push_str(l.t(
            "<p>Создайте пустой закрытый репозиторий и вернитесь к этой форме.</p>",
            "<p>Create an empty private repository and return to this form.</p>",
        ));
        body.push_str(l.t(
            "<a class=\"btn btn-primary\" href=\"/repos/new\">Создать репозиторий</a>",
            "<a class=\"btn btn-primary\" href=\"/repos/new\">Create repository</a>",
        ));
    } else {
        body.push_str(match kind{
            CopyKind::Fork=>l.t("<p>История выбранной ветки будет скопирована в ветку main пустого репозитория.</p>",
                "<p>The selected branch history will be copied into main of the empty repository.</p>"),
            CopyKind::Template=>l.t("<p>Файлы из выбранного коммита станут первым коммитом ветки main. История и другие ветки останутся в исходном репозитории.</p>",
                "<p>Files from the selected commit become the first commit on main. The source keeps its history and other branches.</p>"),
        });
        let op = kind.path();
        body.push_str(&format!(
            "<form id=\"repo-{op}\" method=\"post\" action=\"/r/{source}/{op}\">"
        ));
        browser_issue::hidden(&mut body, &repo.actor.csrf);
        body.push_str(l.t(
            "<label>Исходная ветка <select name=\"branch\" required>",
            "<label>Source branch <select name=\"branch\" required>",
        ));
        for (branch, pin) in &branches {
            body.push_str("<option value=\"");
            browser_issue::safe(&mut body, branch);
            if kind == CopyKind::Template {
                body.push('@');
                body.push_str(pin);
            }
            if branch == "main" {
                body.push_str("\" selected>")
            } else {
                body.push_str("\">")
            }
            browser_issue::safe(&mut body, branch);
            if kind == CopyKind::Template {
                body.push_str(" · ");
                body.push_str(&pin[..12]);
            }
            body.push_str("</option>");
        }
        body.push_str(l.t(
            "</select></label><label>Пустой репозиторий <select name=\"target\" required>",
            "</select></label><label>Empty repository <select name=\"target\" required>",
        ));
        for slug in destinations {
            body.push_str(&format!("<option value=\"{slug}\">{slug}</option>"));
        }
        body.push_str(&format!(
            "</select></label><button class=\"btn btn-primary\">{title}</button></form>"
        ));
    }
    maintenance_pages::end(&mut body);
    match repo.authorized() {
        Some(true) => (200, body),
        Some(false) => browser_denied_lang(l),
        None => unavailable(),
    }
}

pub(super) fn post(
    socket: &UnixDatagram,
    f: &volume::Fence,
    source: &str,
    kind: CopyKind,
    raw: &[u8],
    cookies: &[&str],
) -> Reply {
    use browser_branch::Outcome;
    let l = browser_discussion::locale(cookies);
    let Some(h) = f.maintenance().filter(|h| h.active_member(source)) else {
        return not_found();
    };
    let session = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return browser_denied_lang(l),
        None => return bad_head(),
    };
    let Some(fields) = frontend::fields(raw).filter(|fields| fields.len() == 3) else {
        return bad_view();
    };
    let (Some(choice), Some(target), Some(csrf)) = (
        fields.get("branch"),
        fields.get("target"),
        fields.get("csrf"),
    ) else {
        return bad_view();
    };
    let (branch, shown) = match kind {
        CopyKind::Fork => (choice.as_str(), None),
        CopyKind::Template => {
            let Some((branch, oid)) = choice
                .rsplit_once('@')
                .filter(|(_, oid)| rv_git::hex_id(oid.as_bytes()))
            else {
                return bad_view();
            };
            (branch, Some(oid))
        }
    };
    if !rv_git::valid_branch(branch.as_bytes()) || !copy_lease::slug(target) || target == source {
        return bad_view();
    }
    let repo = match viewer(f, source, &session, l) {
        Ok(v) => v,
        Err(reply) => return reply,
    };
    if !repo_pull_open::csrf_matches(&repo.actor, csrf) {
        return browser_denied_lang(l);
    }
    let conflict = || {
        answer(
            409,
            l.t(
                "Обновите форму, чтобы выбрать текущий коммит и пустой закрытый репозиторий.",
                "Refresh the form to choose a current commit and an empty private repository.",
            ),
        )
    };
    if !repo.actor.visible.contains(target) || !h.fork_destination(target) {
        return conflict();
    }
    let Ok(branches) = repo.branches() else {
        return unavailable();
    };
    let Some((_, pin)) = branches.iter().find(|(name, _)| name == branch) else {
        return conflict();
    };
    if shown.is_some_and(|shown| shown != pin) {
        return conflict();
    }
    let Some(wire) = (browser_fork::Copy {
        kind,
        session: browser_pr::Session {
            digest: &session,
            username: &repo.actor.name,
            csrf,
        },
        source,
        branch,
        target,
        expected: pin,
    })
    .encode() else {
        return unavailable();
    };
    drop(repo);
    match repo_pull_open::exchange_reply(socket, &wire, || h.owner_alive(), Outcome::decode) {
        Some(Outcome::Created) => (303, format!("/r/{target}")),
        Some(Outcome::Conflict) => conflict(),
        Some(Outcome::Denied) => browser_denied_lang(l),
        _ => unavailable(),
    }
}
