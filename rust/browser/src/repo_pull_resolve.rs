// SPDX-License-Identifier: MIT
//! The browser previews the complete conflict files without writing to Git.
//! Only a separately confirmed, tree-bound request crosses to the owner.
mod form;

use super::*;
use browser_pr::{Merge, Outcome, Resolve, Session};
use form::{Action, Form};
use rv_git::{ConflictFile, ReadError, ResolutionChunk};
use rv_ui::{
    self as ui,
    code::Oid,
    pr::{
        self,
        resolve::{self, Chunk, Editor, Stage},
    },
};
use std::os::unix::net::UnixDatagram;

pub(super) const MAX_PAGE: usize = 512 * 1024;

fn render(
    repo: &git_session::Repository<'_>,
    slug: &str,
    row: &repo_facts::Pull,
    revision: Option<u32>,
    locale: ui::Locale,
    files: &[ConflictFile],
    ancestor: &str,
    data: Option<&Form>,
    stage: Stage<'_>,
) -> Result<Reply, ReadError> {
    let actor = &repo.actor;
    let visible = actor
        .visible
        .iter()
        .map(|name| ui::Slug::from_catalog(name))
        .collect::<Option<Vec<_>>>()
        .ok_or(ReadError::Unavailable)?;
    let (chrome, mut scope) =
        git_session::chrome(actor, &visible, slug, "", locale, ui::RepoTab::Pulls)
            .ok_or(ReadError::Denied)?;
    scope.features.compare = true;
    scope.branch = None;

    let chunks: Vec<Vec<_>> = files
        .iter()
        .map(|file| {
            file.chunks
                .iter()
                .map(|chunk| match chunk {
                    ResolutionChunk::Common(text) => Chunk::Common(text),
                    ResolutionChunk::Conflict { source, target } => {
                        Chunk::Conflict { source, target }
                    }
                })
                .collect()
        })
        .collect();
    let files: Vec<_> = files
        .iter()
        .zip(&chunks)
        .map(|(f, chunks)| resolve::File {
            path: &f.path,
            chunks,
        })
        .collect();
    let choices = data.map(Form::choices).unwrap_or_default();
    let editor = Editor {
        revision,
        source: Oid::from_git(&row.src).ok_or(ReadError::Invalid)?,
        target: Oid::from_git(&row.dst).ok_or(ReadError::Invalid)?,
        ancestor: Oid::from_git(ancestor).ok_or(ReadError::Invalid)?,
        files: &files,
        choices: &choices,
        stage,
    };
    let html = resolve::render(chrome, scope, repo_pages::pull(row), editor)
        .map_err(|_| ReadError::Unavailable)?;
    if html.len() > MAX_PAGE {
        return Err(ReadError::TooLarge);
    }
    let status = match stage {
        Stage::Stale => 409,
        Stage::Invalid(_) => 400,
        _ => 200,
    };
    Ok((status, html))
}

enum Step {
    Show(Reply),
    Submit(Vec<u8>),
}

/// Never hold the read gate across an owner call. A stale page may show
/// the user's draft against the original reachable pair, but cannot submit.
fn prepare(
    f: &volume::Fence,
    slug: &str,
    number: u32,
    revision: Option<u32>,
    digest: &[u8; 32],
    locale: ui::Locale,
    data: Option<&Form>,
    refused: bool,
) -> Result<Step, ReadError> {
    let number = std::num::NonZeroU32::new(number).ok_or(ReadError::Invalid)?;
    let selection = repo_facts::Page::Pulls(Some(number), None, Default::default());
    let (repo, mut record) = git_session::Repository::pull_page(f, slug, digest, selection)?;
    let repo_facts::Data::PullDetail(row, _, _) = &mut record else {
        return Err(ReadError::Denied);
    };
    if !repo.previews_merges()
        || repo.actor.access < 2
        || repo.actor.role == ui::Role::Reader
        || data.is_some_and(|v| !repo_pull_open::csrf_matches(&repo.actor, &v.csrf))
    {
        return Err(ReadError::Denied);
    }
    if let Some(n) = revision {
        let history = repo_pull_versions::history(f, row)?;
        let selected = history
            .iter()
            .find(|r| r.number == n)
            .ok_or(ReadError::Stale)?;
        selected.select(row);
    }
    let show = |files: &[ConflictFile], ancestor: &str, stage: Stage<'_>| {
        let reply = render(
            &repo, slug, row, revision, locale, files, ancestor, data, stage,
        )?;
        match repo.authorized() {
            Some(true) if repo.previews_merges() => Ok(Step::Show(reply)),
            Some(_) => Err(ReadError::Denied),
            None => Err(ReadError::Unavailable),
        }
    };
    let open = row.state == pr::State::Open && row.publication == pr::Publication::None;
    if data.is_none() && !open {
        return Err(ReadError::Stale);
    }
    let (plan, current) = match repo.resolution(row) {
        Ok(value) => value,
        Err(ReadError::Stale | ReadError::Invalid | ReadError::TooLarge) => {
            if let Some(v) = data {
                return show(&[], &v.ancestor, Stage::Stale);
            }
            return Err(ReadError::Stale);
        }
        Err(other) => return Err(other),
    };
    let ancestor = rv_git::merge_hex(plan.ancestor);
    let Some(v) = data else {
        return if current {
            show(&plan.files, &ancestor, Stage::Edit)
        } else {
            Err(ReadError::Stale)
        };
    };
    if v.source != row.src || v.target != row.dst || v.ancestor != ancestor {
        return show(&[], &ancestor, Stage::Stale);
    }
    let replacements = v.replacements(&plan.files).ok_or(ReadError::Invalid)?;
    let parts: Vec<_> = replacements.iter().map(String::as_str).collect();
    let stale = !current || !open;
    // The owner accepts an identical confirmed retry only with a durable
    // resolution receipt. The browser never derives success from a moved tip.
    if refused
        || (stale && v.action != Action::Commit)
        || row.publication != pr::Publication::None
        || row.state == pr::State::Closed
    {
        return show(&plan.files, &ancestor, Stage::Stale);
    }
    if v.action == Action::Edit {
        return show(&plan.files, &ancestor, Stage::Edit);
    }
    let files = plan.files.clone();
    let outcome = plan.results(&parts).and_then(|results| {
        plan.resolve(&parts)
            .map(|p| (results, rv_git::merge_hex(p.tree)))
    });
    let Ok((results, tree)) = outcome else {
        if stale {
            return show(&files, &ancestor, Stage::Stale);
        }
        let error = match rv_git::check_replacements(&parts) {
            Err(rv_git::ReplacementError::InvalidBlock(n)) => resolve::Problem::Block(n),
            Err(rv_git::ReplacementError::TooLarge(n)) => resolve::Problem::Size(n),
            Ok(()) => resolve::Problem::Other,
        };
        return show(&files, &ancestor, Stage::Invalid(error));
    };
    if v.action == Action::Preview {
        let tree = Oid::from_git(&tree).ok_or(ReadError::Invalid)?;
        return show(
            &files,
            &ancestor,
            Stage::Preview {
                tree,
                results: &results,
            },
        );
    }
    if v.tree.as_ref() != Some(&tree) {
        return show(&files, &ancestor, Stage::Stale);
    }
    if !repo.previews_merges() || repo.authorized() != Some(true) {
        return Err(ReadError::Denied);
    }
    let request = Resolve {
        pair: Merge {
            session: Session {
                digest,
                username: &repo.actor.name,
                csrf: &v.csrf,
            },
            number: number.get(),
            revision,
            expected_source: &row.src,
            expected_target: &row.dst,
        },
        ancestor: &ancestor,
        tree: &tree,
        replacements: parts,
    };
    request.encode().map(Step::Submit).ok_or(ReadError::Invalid)
}

fn serve(
    f: &volume::Fence,
    slug: &str,
    number: u32,
    revision: Option<u32>,
    cookies: &[&str],
    post: Option<(&UnixDatagram, &Form)>,
) -> Reply {
    if slug != f.slug || !f.maintenance().is_some_and(|h| h.pr_merge_commit()) {
        return not_found();
    }
    let digest = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return not_found(),
        None => return bad_head(),
    };
    let l = browser_discussion::locale(cookies);
    let locale = if l.ru { ui::Locale::Ru } else { ui::Locale::En };
    let mut refused = false;
    loop {
        let mut packet = match prepare(f, slug, number, revision, &digest, locale, post.map(|p| p.1), refused) {
            Ok(Step::Show(reply)) => return reply,
            Ok(Step::Submit(bytes)) if !refused && post.is_some() => bytes,
            Err(ReadError::Denied) => return browser_denied_lang(l),
            Err(ReadError::Invalid) => return bad_view(),
            Err(ReadError::Stale) => return answer(409, l.t(
                "Редактор больше недоступен. Вернитесь к запросу и проверьте состояние веток.",
                "The editor is no longer available. Return to the pull request and check both branches.",
            )),
            _ => return unavailable(),
        };
        let Some((socket, _)) = post else {
            return not_found();
        };
        let result = repo_pull_open::exchange(socket, &packet, || {
            f.maintenance().is_some_and(|h| h.owner_alive())
        })
        .unwrap_or(Outcome::Uncertain);
        packet.fill(0);
        match result {
            Outcome::Resolved(n) | Outcome::Existing(n) if n == number => {
                return (303, format!("/r/{slug}/pulls/{number}"))
            }
            // Fresh authorization and a read-only draft, never another write.
            Outcome::Stale => refused = true,
            Outcome::Denied => return browser_denied_lang(l),
            Outcome::Limit => {
                return answer(
                    409,
                    l.t(
                        "Достигнут лимит записей репозитория. Ветки не изменились.",
                        "The repository write limit was reached. Neither branch changed.",
                    ),
                )
            }
            Outcome::Busy => {
                return answer(
                    503,
                    l.t(
                        "Сервер занят. Вернитесь к запросу и проверьте его состояние.",
                        "Server busy. Return to the pull request and check its status.",
                    ),
                )
            }
            _ => return answer(
                503,
                l.t(
                    "Не удалось подтвердить запись. Проверьте исходную ветку перед повтором.",
                    "Could not confirm the update. Check the source branch before trying again.",
                ),
            ),
        }
    }
}

pub(super) fn page(
    f: &volume::Fence,
    slug: &str,
    number: u32,
    revision: Option<u32>,
    cookies: &[&str],
) -> Reply {
    serve(f, slug, number, revision, cookies, None)
}

pub(super) fn post(
    socket: &UnixDatagram,
    f: &volume::Fence,
    slug: &str,
    raw: &[u8],
    cookies: &[&str],
) -> Reply {
    if slug != f.slug || !f.maintenance().is_some_and(|h| h.pr_merge_commit()) {
        return not_found();
    }
    let Some(data) = Form::parse(slug, raw) else {
        return bad_view();
    };
    serve(
        f,
        slug,
        data.number,
        data.revision,
        cookies,
        Some((socket, &data)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn editor_and_submission_only_match_the_primary_nested_lane() {
        let get = "/r/project/pulls/23/conflicts";
        let post = "/r/project/pulls/resolve";
        for (path, method, other) in [(get, "GET", "POST"), (post, "POST", "GET")] {
            assert_eq!(
                owned_fd::lane(path, method),
                Some((owned_fd::Lane::Nested, Some("project")))
            );
            assert!(owned_fd::lane(path, other).is_none());
            assert!(owned_fd::lane(&format!("{path}?x=1"), method).is_none());
            assert!(!owned_fd::peer_read(path, method, "project"));
        }
        assert_eq!(frontend::target(get), get);
        assert_eq!(frontend::target(post), "/");
        for bad in ["0", "-1", "23/4", "01", "abc", "2147483648"] {
            let path = get.replace("23", bad);
            assert!(owned_fd::lane(&path, "GET").is_none());
            assert_eq!(frontend::target(&path), "/");
        }
    }
}
