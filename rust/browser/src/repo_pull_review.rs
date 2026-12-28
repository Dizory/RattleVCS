// SPDX-License-Identifier: MIT
//! Attach live, read-only ancestry to the primary repository's open PR.
//! Recorded tips are a statement about what was reviewed. A moved or
//! missing branch must not silently replace that statement.
use super::*;
use rv_git::{BranchPin, CompareMode, MergeBase, ReadError};
use rv_ui::{
    code::Oid,
    pr::{self, Merge},
};

fn relation(base: &MergeBase, ahead: usize, behind: usize) -> Merge {
    match base {
        MergeBase::Ambiguous => Merge::Ambiguous,
        MergeBase::Unrelated => Merge::Unrelated,
        MergeBase::Unique(_) if ahead == 0 => Merge::AlreadyMerged,
        MergeBase::Unique(_) if behind == 0 => Merge::FastForward,
        MergeBase::Unique(_) => Merge::Diverged,
    }
}

pub(super) fn page(
    f: &volume::Fence,
    slug: &str,
    digest: &[u8; 32],
    selection: repo_facts::Page,
    loc: rv_ui::Locale,
    mut features: repo_pages::Features,
) -> Reply {
    let (repo, data) = match git_session::Repository::pull_page(f, slug, digest, selection) {
        Ok(value) => value,
        Err(ReadError::Denied) => return not_found(),
        Err(_) => return unavailable(),
    };
    let repo_facts::Data::PullDetail(row, _, _) = &data else {
        return not_found();
    };
    let mut preview = pr::Compare::default();
    let refs;
    let history;
    if row.state == pr::State::Open && row.publication == pr::Publication::None {
        refs = match repo.branches() {
            Ok(v) => v,
            Err(ReadError::Denied) => return not_found(),
            Err(_) => return unavailable(),
        };
        let current = |branch: &str| {
            refs.iter()
                .find(|(b, _)| b == branch)
                .and_then(|(_, id)| Oid::from_git(id))
        };
        preview.current_source = current(&row.source);
        preview.current_target = current(&row.target);
        if preview.current_source.map(|o| o.as_str()) != Some(row.src.as_str())
            || preview.current_target.map(|o| o.as_str()) != Some(row.dst.as_str())
        {
            preview.status = Merge::Stale;
        } else {
            history = repo.compare(
                BranchPin {
                    name: &row.target,
                    tip: &row.dst,
                },
                BranchPin {
                    name: &row.source,
                    tip: &row.src,
                },
                CompareMode::History,
                None,
            );
            match &history {
                Ok(h) => {
                    preview.status = relation(&h.merge_base, h.ahead, h.behind);
                    if let MergeBase::Unique(id) = &h.merge_base {
                        preview.merge_base = Oid::from_git(id)
                    }
                    preview.ahead = h.ahead.try_into().ok();
                    preview.behind = h.behind.try_into().ok();
                }
                Err(ReadError::Denied) => return not_found(),
                Err(ReadError::Stale) => return unavailable(),
                // A bounded preview is optional. Still serve the authorized
                // record without claiming the tips are suitable for merging.
                Err(_) => (),
            }
        }
    }
    features.pr_actions.merge &= f.maintenance().is_some_and(|h| h.pr_merge());
    let Some(page) =
        repo_pages::render_with_review(&repo.actor, slug, loc, &data, features, preview)
    else {
        return not_found();
    };
    if page.len() > browser_issue::MAX_PAGE {
        return unavailable();
    }
    match repo.authorized() {
        Some(true) => (200, page),
        Some(false) => not_found(),
        None => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_unique_base_with_no_target_only_commits_allows_a_fast_forward() {
        let base = MergeBase::Unique("a".repeat(40));
        assert_eq!(relation(&base, 2, 0), Merge::FastForward);
        assert_eq!(relation(&base, 0, 0), Merge::AlreadyMerged);
        assert_eq!(relation(&base, 0, 3), Merge::AlreadyMerged);
        assert_eq!(relation(&base, 2, 3), Merge::Diverged);
        assert_eq!(relation(&MergeBase::Unrelated, 2, 1), Merge::Unrelated);
        assert_eq!(relation(&MergeBase::Ambiguous, 1, 1), Merge::Ambiguous);
    }
}
