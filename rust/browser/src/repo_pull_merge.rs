// SPDX-License-Identifier: MIT
//! A scoped confirmation names a PR and its exact reviewed tips. Only the
//! owner resolves branches, checks ancestry and publishes the update.
use super::*;
use browser_pr::{Approval, Merge, MergeCommit, Outcome, Session, UpdateBranch};
use rv_git::ReadError;
use std::os::unix::net::UnixDatagram;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    FastForward,
    MergeCommit,
    Squash,
    UpdateBranch,
}

enum Confirmation {
    FastForward,
    MergeCommit(Commit),
    Squash(Commit),
    UpdateBranch { ancestor: String, tree: String },
}

struct Form {
    number: u32,
    revision: Option<u32>,
    csrf: String,
    source: String,
    target: String,
    confirmation: Confirmation,
}

struct Commit {
    ancestor: String,
    tree: String,
    subject: String,
    description: String,
}

fn parse_form(slug: &str, raw: &[u8], action: Action) -> Option<Form> {
    let mut fields = [const { None }; 10];
    for pair in raw.split(|&b| b == b'&') {
        let i = pair.iter().position(|&b| b == b'=')?;
        let (index, max) = match &pair[..i] {
            b"csrf" => (0, 43),
            b"slug" => (1, 63),
            b"id" => (2, 10),
            b"expected_source" => (3, 40),
            b"expected_target" => (4, 40),
            b"expected_ancestor" if action != Action::FastForward => (5, 40),
            b"expected_tree" if action != Action::FastForward => (6, 40),
            b"subject" if matches!(action, Action::MergeCommit | Action::Squash) => (7, 512),
            b"description" if matches!(action, Action::MergeCommit | Action::Squash) => (8, 1024),
            b"revision" => (9, 2),
            _ => return None,
        };
        let value = browser_issue::unquote(&pair[i + 1..], max)?;
        if fields[index].replace(value).is_some() {
            return None;
        }
    }
    let [
        csrf,
        repo,
        id,
        source,
        target,
        ancestor,
        tree,
        subject,
        description,
        revision,
    ] = fields;
    let revision = match revision {
        Some(raw) => Some(repo_pull_versions::number(&raw)?),
        None => None,
    };
    let (csrf, source, target) = (csrf?, source?, target?);
    let number = u32::try_from(copy_lease::decimal(&id?)?).ok()?;
    if repo? != slug
        || !(1..=i32::MAX as u32).contains(&number)
        || csrf.len() != 43
        || !csrf.bytes().all(alnum)
        || source == target
        || !rv_git::hex_id(source.as_bytes())
        || !rv_git::hex_id(target.as_bytes())
    {
        return None;
    }
    let confirmation = if action == Action::FastForward {
        Confirmation::FastForward
    } else {
        let (ancestor, tree) = (ancestor?, tree?);
        if !rv_git::hex_id(ancestor.as_bytes())
            || !rv_git::hex_id(tree.as_bytes())
            || ancestor == tree
            || ancestor == source || (ancestor == target && action != Action::Squash)
            || tree == source || tree == target
        {
            return None;
        }
        if action == Action::UpdateBranch {
            Confirmation::UpdateBranch { ancestor, tree }
        } else {
            let subject = subject?.trim().to_owned();
            let description = field(&description?, true)?.trim().to_owned();
            if subject.is_empty()
                || subject.chars().count() > 128
                || description.chars().count() > 256
                || subject
                    .chars()
                    .any(|c| c.is_control() || (!printable::ok(c) && !separator(c)))
            {
                return None;
            }
            let commit = Commit {
                ancestor,
                tree,
                subject,
                description,
            };
            if action == Action::Squash { Confirmation::Squash(commit) }
            else { Confirmation::MergeCommit(commit) }
        }
    };
    Some(Form {
        number,
        revision,
        csrf,
        source,
        target,
        confirmation,
    })
}

fn prepare(
    f: &volume::Fence,
    slug: &str,
    digest: &[u8; 32],
    v: &Form,
) -> Result<Vec<u8>, ReadError> {
    let repo = repo_pull_open::writer(f, slug, digest, &v.csrf)?;
    if (v.revision.is_some() || matches!(v.confirmation, Confirmation::UpdateBranch { .. } | Confirmation::Squash(_)))
        && !repo.previews_merges()
    {
        return Err(ReadError::Denied);
    }
    let pair = Merge {
        session: Session {
            digest,
            username: &repo.actor.name,
            csrf: &v.csrf,
        },
        number: v.number,
        revision: v.revision,
        expected_source: &v.source,
        expected_target: &v.target,
    };
    match &v.confirmation {
        Confirmation::MergeCommit(commit) | Confirmation::Squash(commit) => {
            let request = MergeCommit {
                pair,
                approval: Approval { ancestor: &commit.ancestor, tree: &commit.tree,
                                     subject: &commit.subject, description: &commit.description },
            };
            if matches!(v.confirmation, Confirmation::Squash(_)) { request.encode_squash() }
            else { request.encode() }
        },
        Confirmation::UpdateBranch { ancestor, tree } => UpdateBranch {
            pair,
            ancestor,
            tree,
        }
        .encode(),
        Confirmation::FastForward => pair.encode(),
    }
    .ok_or(ReadError::Invalid)
}

pub(super) fn merge(
    socket: &UnixDatagram,
    f: &volume::Fence,
    slug: &str,
    raw: &[u8],
    cookies: &[&str],
    action: Action,
) -> Reply {
    if slug != f.slug
        || !f.maintenance().is_some_and(|h| {
            if action != Action::FastForward {
                h.pr_merge_commit()
            } else {
                h.pr_merge()
            }
        })
    {
        return not_found();
    }
    let digest = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return not_found(),
        None => return bad_head(),
    };
    let l = browser_discussion::locale(cookies);
    let Some(v) = parse_form(slug, raw, action) else {
        return bad_view();
    };
    let mut packet = match prepare(f, slug, &digest, &v) {
        Ok(buf) => buf,
        Err(ReadError::Denied) => return browser_denied_lang(l),
        Err(_) => return unavailable(),
    };
    let outcome = repo_pull_open::exchange(socket, &packet, || {
        f.maintenance().is_some_and(|h| h.owner_alive())
    })
    .unwrap_or(Outcome::Uncertain);
    packet.fill(0);
    let url = format!("/r/{slug}/pulls/{}", v.number);
    match outcome {
        Outcome::Updated(n) | Outcome::Existing(n)
            if n == v.number && action == Action::UpdateBranch =>
        {
            (303, format!("{url}/revisions/{}", v.revision.unwrap_or(0) + 1))
        }
        Outcome::Merged(n) | Outcome::Existing(n)
            if n == v.number && action != Action::UpdateBranch =>
        {
            (303, url)
        }
        Outcome::Stale => {
            // Re-read the current state and session. Never re-submit with
            // different OIDs from the reviewed pair, even on an exact retry.
            let flags = repo_pages::Features {
                discussions: true,
                merge_conflict: true,
                update_conflict: action == Action::UpdateBranch,
                ..Default::default()
            };
            match repo_pages::page(f, &url, cookies, flags) {
                (200, body) => (409, body),
                other => other,
            }
        }
        Outcome::Denied => browser_denied_lang(l),
        Outcome::Busy => answer(503, l.t(
            "Сервер занят. Откройте запрос позже и проверьте его состояние.",
            "Server busy. Reopen the pull request later to check its status.",
        )),
        Outcome::Limit => answer(409, l.t(
            "Достигнут лимит записей репозитория. Ветки не изменились.",
            "The repository write limit was reached. Neither branch changed.",
        )),
        Outcome::Unavailable => unavailable(),
        _ if action == Action::UpdateBranch => answer(503, l.t(
            "Не удалось подтвердить обновление. Проверьте исходную ветку перед повтором.",
            "Could not confirm the update. Check the source branch before trying again.",
        )),
        _ => answer(503, l.t(
            "Сервер не подтвердил слияние. Проверьте запрос и целевую ветку перед повторной отправкой.",
            "Could not confirm the merge. Check the pull request and target branch before retrying.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_scoped_post_can_reach_merge() {
        for url in [
            "/r/project/pulls/merge",
            "/r/project/pulls/merge-commit",
            "/r/project/pulls/update-branch",
        ] {
            assert_eq!(
                owned_fd::lane(url, "POST"),
                Some((owned_fd::Lane::Nested, Some("project")))
            );
            assert!(owned_fd::lane(&format!("{url}?id=1"), "POST").is_none());
            for method in ["GET", "HEAD", "PUT"] {
                assert!(owned_fd::lane(url, method).is_none());
            }
            assert!(!owned_fd::peer_read(url, "POST", "project"));
        }
    }
    #[test]
    fn two_parent_confirmation_needs_a_full_plan_and_a_valid_message() {
        let pair = format!(
            "csrf={}&slug=project&id=27&expected_source={}&expected_target={}",
            "X".repeat(43),
            "a".repeat(40),
            "b".repeat(40)
        );
        let raw = format!(
            "{pair}&expected_ancestor={}&expected_tree={}&subject=Merge+PR&description=A%0D%0AB",
            "c".repeat(40),
            "d".repeat(40)
        );
        let read = |s: &str| parse_form("project", s.as_bytes(), Action::MergeCommit);
        let Confirmation::MergeCommit(change) = read(&raw).unwrap().confirmation else {
            panic!("expected a two-parent merge");
        };
        assert_eq!(
            read(&format!("{raw}&revision=32")).unwrap().revision,
            Some(32)
        );
        assert_eq!(
            (change.subject.as_str(), change.description.as_str()),
            ("Merge PR", "A\nB")
        );
        assert!(read(&pair).is_none());
        assert!(parse_form("project", raw.as_bytes(), Action::FastForward).is_none());
        for bad in [
            raw.replace("Merge+PR", "+++"),
            raw.replace("Merge+PR", "A%0AB"),
            raw.replace("A%0D%0AB", "%00"),
            raw.replace("Merge+PR", &"x".repeat(129)),
            raw.replace("A%0D%0AB", &"y".repeat(257)),
            raw.replace("expected_tree", "expected_target"),
            raw.replace(&"c".repeat(40), &"a".repeat(40)),
            format!("{raw}&force=1"),
        ] {
            assert!(read(&bad).is_none());
        }
    }
    #[test]
    fn updating_the_source_takes_the_exact_clean_plan_and_no_merge_message() {
        let pair = format!(
            "csrf={}&slug=project&id=27&expected_source={}&expected_target={}",
            "X".repeat(43),
            "a".repeat(40),
            "b".repeat(40)
        );
        let plan = format!(
            "{pair}&expected_ancestor={}&expected_tree={}",
            "c".repeat(40),
            "d".repeat(40)
        );
        let read = |s: &str| parse_form("project", s.as_bytes(), Action::UpdateBranch);
        let form = read(&plan).unwrap();
        assert!(matches!(
            form.confirmation,
            Confirmation::UpdateBranch { .. }
        ));
        assert_eq!(form.revision, None);
        assert_eq!(
            read(&format!("{plan}&revision=3")).unwrap().revision,
            Some(3)
        );
        assert!(read(&pair).is_none());
        assert!(parse_form("project", plan.as_bytes(), Action::MergeCommit).is_none());
        assert!(parse_form("project", plan.as_bytes(), Action::FastForward).is_none());
        for extra in [
            "&subject=merge",
            "&description=",
            "&force=1",
            "&source=main",
            "&revision=0",
            "&revision=02",
            "&target=main",
        ] {
            assert!(read(&format!("{plan}{extra}")).is_none());
        }
        for replacement in ["a", "b", "c", "0"] {
            assert!(read(&plan.replace(&"d".repeat(40), &replacement.repeat(40))).is_none());
        }
    }

    #[test]
    fn merge_forms_bind_one_number_and_two_distinct_reviewed_tips() {
        let form = |slug: &str, raw: &[u8]| parse_form(slug, raw, Action::FastForward);
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let raw = format!(
            "csrf={}&slug=project&id=27&expected_source={a}&expected_target={b}",
            "T".repeat(43)
        );
        let v = form("project", raw.as_bytes()).unwrap();
        assert_eq!(v.revision, None);
        assert_eq!(
            form("project", format!("{raw}&revision=2").as_bytes())
                .unwrap()
                .revision,
            Some(2)
        );
        assert_eq!(
            (v.number, v.source.as_str(), v.target.as_str()),
            (27, a.as_str(), b.as_str())
        );
        assert!(form("elsewhere", raw.as_bytes()).is_none());
        for extra in [
            "&id=27",
            "&target=main",
            "&source=topic",
            "&agent=me",
            "&force=1",
            "&revision=0",
            "&revision=33",
            "&revision=01",
            "&revision=1&revision=1",
            "&csrf=other",
            "&",
        ] {
            assert!(form("project", format!("{raw}{extra}").as_bytes()).is_none());
        }
        for bad in ["0", "01", "-1", "1+", "2147483648", ""] {
            assert!(
                form(
                    "project",
                    raw.replace("id=27", &format!("id={bad}")).as_bytes()
                )
                .is_none()
            );
        }
        for bad in [
            b,
            "0".repeat(40),
            "A".repeat(40),
            "z".repeat(40),
            "a".repeat(39),
        ] {
            assert!(form("project", raw.replace(&a, &bad).as_bytes()).is_none());
        }
        for field in raw.split('&') {
            assert!(form("project", raw.replace(field, "").as_bytes()).is_none());
        }
    }
}
