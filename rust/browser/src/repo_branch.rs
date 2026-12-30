// SPDX-License-Identifier: MIT
//! A branch form selects a source branch. Pin its current tip before asking
//! the owner to publish the absent destination under its write gate.
use super::*;
use browser_branch::{Create, Outcome};
use std::os::unix::net::UnixDatagram;

pub(super) fn delete(socket: &UnixDatagram, f: &volume::Fence, slug: &str, raw: &[u8], cookies: &[&str]) -> Reply {
    use browser_branch::{Delete, DeleteOutcome};
    let l = browser_discussion::locale(cookies);
    let Some(fields) = frontend::fields(raw).filter(|f| f.len() == 3) else { return bad_view(); };
    let (Some(branch), Some(expected), Some(csrf)) = (fields.get("branch"), fields.get("expected"), fields.get("csrf"))
        else { return bad_view(); };
    if !rv_git::valid_branch(branch.as_bytes()) || !rv_git::hex_id(expected.as_bytes()) { return bad_view(); }
    let Some(h) = f.maintenance().filter(|h| h.is_hot() && (slug == f.slug || h.active_member(slug))) else { return not_found(); };
    let session = match human_auth::cookie(cookies) {
        Some(Some(digest)) => digest, Some(None) => return browser_denied_lang(l), None => return bad_head(),
    };
    let repo = match repo_pull_open::writer(f, slug, &session, csrf) {
        Ok(repo) => repo, Err(rv_git::ReadError::Denied) => return browser_denied_lang(l),
        Err(_) => return unavailable(),
    };
    let request = Delete {
        session: browser_pr::Session { digest: &session, username: &repo.actor.name, csrf },
        slug, branch, expected,
    };
    let Some(wire) = request.encode() else { return bad_view(); };
    drop(repo);
    match repo_pull_open::exchange_reply(socket, &wire, || h.owner_alive(), DeleteOutcome::decode) {
        Some(DeleteOutcome::Deleted) => (303, format!("/r/{slug}")),
        Some(DeleteOutcome::Denied) => browser_denied_lang(l),
        Some(DeleteOutcome::Stale) => answer(409, l.t("Ветка изменилась. Откройте её заново.", "The branch moved. Reopen it before deleting.")),
        Some(DeleteOutcome::Protected) => answer(409, l.t("Ветка защищена от удаления.", "This branch is protected from deletion.")),
        Some(DeleteOutcome::Dependencies) => answer(409, l.t("Ветка используется в открытом запросе или в материалах репозитория.", "An open review or a repository artifact still uses this branch.")),
        Some(DeleteOutcome::Packed) => answer(409, l.t("Ветка имеет упакованную ссылку Git.", "This branch has a packed Git ref.")),
        _ => unavailable(),
    }
}

pub(super) fn post(socket: &UnixDatagram, f: &volume::Fence, raw: &[u8], cookies: &[&str]) -> Reply {
    let l = browser_discussion::locale(cookies);
    let fields = match frontend::fields(raw) {
        Some(v) if v.len() == 4 => v,
        _ => return bad_view(),
    };
    let (Some(slug), Some(csrf), Some(source), Some(target)) =
        (fields.get("slug"), fields.get("csrf"), fields.get("source"), fields.get("new"))
    else { return bad_view(); };
    if source == target || !copy_lease::slug(slug) || !rv_git::valid_branch(source.as_bytes())
        || !rv_git::valid_branch(target.as_bytes()) || target == "main" {
        return bad_view();
    }
    let Some(h) = f.maintenance().filter(|h| h.active_member(slug)) else { return not_found(); };
    let session = match human_auth::cookie(cookies) {
        Some(Some(digest)) => digest, Some(None) => return browser_denied_lang(l), None => return bad_head(),
    };
    let repo = match repo_pull_open::writer(f, slug, &session, csrf) {
        Ok(repo) => repo, Err(rv_git::ReadError::Denied) => return browser_denied_lang(l),
        Err(_) => return unavailable(),
    };
    let Ok(branches) = repo.branches() else { return unavailable(); };
    let conflict = || answer(409, l.t(
        "Ветка не создана. Проверьте имя и исходную ветку.",
        "Branch not created. Check its name and source branch.",
    ));
    if branches.iter().any(|(name, _)| name == target) { return conflict(); }
    let Some((_, pin)) = branches.iter().find(|(name, _)| name == source) else { return conflict(); };
    let request = Create {
        session: browser_pr::Session { digest: &session, username: &repo.actor.name, csrf },
        slug, source, target, expected: pin,
    };
    let Some(wire) = request.encode() else { return unavailable(); };
    drop(repo);
    match repo_pull_open::exchange_reply(socket, &wire, || h.owner_alive(), Outcome::decode) {
        Some(Outcome::Created) => (303, format!("/r/{slug}?branch={}", target.replace('/', "%2F"))),
        Some(Outcome::Conflict) => conflict(),
        Some(Outcome::Denied) => browser_denied_lang(l),
        _ => unavailable(),
    }
}
