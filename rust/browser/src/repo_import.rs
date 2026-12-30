// SPDX-License-Identifier: MIT
//! Read-only follow-up for normal Git publication into a new repository.
use super::*;

pub(super) fn page(f: &volume::Fence, slug: &str, cookies: &[&str]) -> Reply {
    let words = browser_discussion::locale(cookies);
    let locale = if words.ru {
        rv_ui::Locale::Ru
    } else {
        rv_ui::Locale::En
    };
    let session = match human_auth::cookie(cookies) {
        Some(Some(session)) => session,
        Some(None) => return not_found(),
        None => return bad_head(),
    };
    let repo = match git_session::Repository::open(f, slug, &session, Duration::from_secs(4)) {
        Ok(repo) if repo.actor.access >= 2 => repo,
        Ok(_) | Err(rv_git::ReadError::Denied) => return not_found(),
        Err(_) => return unavailable(),
    };
    let Some(visible): Option<Vec<_>> = repo
        .actor
        .visible
        .iter()
        .map(|name| rv_ui::Slug::from_catalog(name))
        .collect()
    else {
        return unavailable();
    };
    let Ok(branches) = repo.branches() else {
        return unavailable();
    };
    let main = branches.iter().find(|(name, _)| name == "main");
    let Some(archive) = workspace::repository_archive::read(f, slug) else {
        return unavailable();
    };
    let state = match main {
        Some((_, tip)) => {
            let Some(oid) = rv_ui::code::Oid::from_git(tip) else {
                return unavailable();
            };
            rv_ui::repo_import::State::Published(oid)
        }
        None if archive.archived => rv_ui::repo_import::State::Archived,
        None if branches.is_empty() => rv_ui::repo_import::State::Empty,
        None => rv_ui::repo_import::State::OtherBranches,
    };
    let branch = main.map_or("main", |(name, _)| name.as_str());
    let Some((chrome, header)) = git_session::chrome(
        &repo.actor,
        &visible,
        slug,
        branch,
        locale,
        rv_ui::RepoTab::Code,
    ) else {
        return unavailable();
    };
    let Some(body) = rv_ui::repo_import::page(chrome, header, &f.origin, state) else {
        return unavailable();
    };
    match repo.authorized() {
        Some(true) => (200, body),
        Some(false) => not_found(),
        None => unavailable(),
    }
}
