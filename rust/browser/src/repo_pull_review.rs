// SPDX-License-Identifier: MIT
//! A push never substitutes a new tip into an old confirmation. Each review
//! uses the opening pair or a numbered snapshot witnessed by the owner.
use super::*;
use rv_git::{BranchPin, CompareMode, MergeBase, MergePreview, MergeReason, ReadError};
use rv_ui::{
    code::Oid,
    pr::{self, Merge},
};

// A conversation can include 32 revisions, the review summary for all
// 128 events, a reviewer picker and one page of 20 formatted replies.
pub(super) const MAX_PAGE: usize = 512 * 1024;

fn relation(base: &MergeBase, ahead: usize, behind: usize) -> Merge {
    match base {
        MergeBase::Ambiguous => Merge::Ambiguous,
        MergeBase::Unrelated => Merge::Unrelated,
        MergeBase::Unique(_) if ahead == 0 => Merge::AlreadyMerged,
        MergeBase::Unique(_) if behind == 0 => Merge::FastForward,
        MergeBase::Unique(_) => Merge::Diverged,
    }
}

fn conflict<'a>(
    path: &'a rv_git::MergeConflict,
    files: &[rv_git::ChangedFile],
) -> pr::Conflict<'a> {
    use pr::ConflictReason as Why;
    let reason = match path.reason {
        MergeReason::Overlap => Why::Overlap,
        MergeReason::Binary => Why::Binary,
        MergeReason::Mode => Why::Mode,
        MergeReason::AddAdd => Why::AddAdd,
        MergeReason::ModifyDelete => Why::ModifyDelete,
        MergeReason::FileDirectory => Why::FileDirectory,
        MergeReason::TooLarge => Why::TooLarge,
        MergeReason::UnsafePath => Why::UnsafePath,
        MergeReason::Attributes => Why::Attributes,
        MergeReason::Rename => Why::Rename,
        MergeReason::Ambiguous => Why::Ambiguous,
    };
    pr::Conflict {
        path: &path.path,
        reason: Some(reason),
        comparison_file: files.iter().position(|file| file.path == path.path),
    }
}

pub(super) fn page(
    f: &volume::Fence,
    slug: &str,
    digest: &[u8; 32],
    selection: repo_facts::Page,
    loc: rv_ui::Locale,
    mut features: repo_pages::Features,
    requested: Option<u32>,
) -> Reply {
    let repo_facts::Page::Pulls(Some(id), after, _) = selection else {
        return not_found();
    };
    let snapshot = repo_facts::Page::PullOverview(id, after);
    let (repo, mut data) = match git_session::Repository::pull_page(f, slug, digest, snapshot) {
        Ok(value) => value,
        Err(ReadError::Denied) => return not_found(),
        Err(_) => return unavailable(),
    };
    let repo_facts::Data::PullDetail(row, comments, next) = &mut data else {
        return not_found();
    };
    let Some(archive)=workspace::repository_archive::read(f,slug)else{return unavailable()};
    if archive.archived { features.archived(); }
    let mut preview = pr::Compare::default();
    let history_result = repo_pull_versions::history(f, row);
    let verified = history_result.is_ok();
    let versions = match history_result {
        Ok(v) => v,
        Err(_) if requested.is_none() => Vec::new(),
        Err(ReadError::Stale) => return not_found(),
        Err(_) => return unavailable(),
    };
    let latest = versions.last();
    let last = latest.map_or(0, |v| v.number);
    if requested.is_some_and(|n| n > last) {
        return not_found();
    }
    // Historical commits and files are immutable. Reopening an older
    // confirmation instead shows where to resume without a submit action.
    let expired = requested.is_some_and(|n| n != last);
    features.merge_conflict |= expired;
    let resolved = latest.filter(|v| v.kind == pr::UpdateKind::Resolution);
    let selected = latest.filter(|v| {
        !expired
            && (requested.is_some()
                || row.state == pr::State::Merged
                || (row.state == pr::State::Open
                    && (v.kind == pr::UpdateKind::BranchUpdate
                        || (v.kind == pr::UpdateKind::Resolution && v.number > 1))))
    });
    let overview;
    let reviews;
    let mut last_review = None;
    if row.count <= 128 {
        if comments.len() != row.count as usize {
            return unavailable();
        }
        let Some(slug) = rv_ui::Slug::from_catalog(slug) else {
            return not_found();
        };
        let notes: Vec<_> = comments.iter().map(repo_pages::pull_comment).collect();
        overview = pr::ThreadOverview::new(slug, repo_pages::pull(row).id, last, &notes);
        preview.threads = Some(&overview);
        if verified {
            let pin = match selected {
                Some(v) => pr::ReviewPin::new(v.number, &v.source, &v.target),
                None => pr::ReviewPin::new(0, &row.src, &row.dst),
            };
            last_review = repo_pull_versions::last_review(row, &versions, &repo.actor.name, &notes);
            reviews = pr::ReviewSummary::new(&row.author, pin, &notes);
            preview.reviews = Some(&reviews);
        }
        // Paginate the very same snapshot after accounting for later replies.
        if let Some(cursor) = after {
            comments.retain(|comment| comment.id > cursor);
        }
        *next = repo_facts::take(comments, |comment| comment.id);
    }
    let Some(updates) = repo_pull_versions::updates(&versions) else {
        return unavailable();
    };
    preview.versions = pr::Versions {
        selected: selected.map(|v| v.number),
        updates: &updates,
        last_review,
    };
    if let Some(version) = selected {
        version.select(row);
    }
    let repo_facts::Data::PullDetail(row, _, _) = &data else {
        return not_found();
    };
    let refs;
    let history;
    let conflicts;
    let merge_commit = repo.previews_merges();
    if let (pr::State::Merged, Some(result)) = (row.state, row.merged.as_deref()) {
        if resolved.is_some_and(|v| v.source == result) {
            preview.resolution = Oid::from_git(result);
        }
        // Only link through a current first-parent witness. An ordinary
        // later push does not make the reviewed merge commit disappear.
        refs = match repo.branches() {
            Ok(refs) => refs,
            Err(ReadError::Denied) => return not_found(),
            Err(_) => Vec::new(),
        };
        if let Some((branch, tip)) = refs.iter().find(|(name, _)| name == &row.target) {
            let available = if tip == result {
                true
            } else {
                match repo.commit(branch, tip, result, None, None) {
                    Ok(_) => true,
                    Err(ReadError::Denied) => return not_found(),
                    Err(_) => false,
                }
            };
            if available {
                preview.result_tip = Oid::from_git(tip);
            }
        }
    } else if row.state == pr::State::Open && row.publication == pr::Publication::None {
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
        let original = preview.current_source.map(|o| o.as_str()) == Some(row.src.as_str());
        let target_unchanged = preview.current_target.map(|o| o.as_str()) == Some(row.dst.as_str());
        // A published resolution on the original pair also has an existing
        // unversioned confirmation. Further pushes never inherit that exception.
        if target_unchanged && merge_commit && !expired {
            preview.resolution = preview.current_source.filter(|tip| {
                resolved.is_some_and(|v| {
                    v.source == tip.as_str() && (selected.is_some() || v.number == 1)
                })
            });
        }
        if expired || !target_unchanged || (!original && preview.resolution.is_none()) {
            preview.status = Merge::Stale;
        } else {
            let source = preview.resolution.map(|id| id.as_str()).unwrap_or(&row.src);
            let compare = |mode| {
                repo.compare(
                    BranchPin {
                        name: &row.target,
                        tip: &row.dst,
                    },
                    BranchPin {
                        name: &row.source,
                        tip: source,
                    },
                    mode,
                    None,
                )
            };
            history = compare(if merge_commit && original {
                CompareMode::MergePreview
            } else {
                CompareMode::History
            });
            match &history {
                Ok(h) => {
                    preview.status = relation(&h.merge_base, h.ahead, h.behind);
                    if let MergeBase::Unique(id) = &h.merge_base {
                        preview.merge_base = Oid::from_git(id)
                    }
                    preview.ahead = h.ahead.try_into().ok();
                    preview.behind = h.behind.try_into().ok();
                    preview.source_tree = Oid::from_git(&h.head_tree);
                    match &h.merge {
                        Some(MergePreview::Clean { tree }) => {
                            preview.merge_tree = Oid::from_git(tree);
                            preview.status = Merge::ThreeWay;
                        }
                        Some(MergePreview::Conflicts { paths, count }) => {
                            // A conflict concerns the two current files, not
                            // just the source change since their merge base.
                            // Use the reader's actual path order for links.
                            let files = match compare(CompareMode::Tips) {
                                Ok(diff) => diff.files.unwrap_or_default(),
                                Err(ReadError::Denied) => return not_found(),
                                Err(ReadError::Stale) => return unavailable(),
                                Err(_) => Vec::new(),
                            };
                            conflicts = paths
                                .iter()
                                .map(|p| conflict(p, &files))
                                .collect::<Vec<_>>();
                            preview.status = Merge::Conflicted;
                            preview.conflicts = &conflicts;
                            preview.conflict_count = (*count).try_into().ok();
                            preview.conflicts_truncated = *count > paths.len();
                        }
                        Some(MergePreview::Limited(detail)) => {
                            preview.status = Merge::Unsupported;
                            preview.limitation = Some(conflict(detail, &[]));
                        }
                        Some(MergePreview::Unsupported) => preview.status = Merge::Unsupported,
                        None => (),
                    }
                }
                Err(ReadError::Denied) => return not_found(),
                Err(ReadError::Stale) => return unavailable(),
                // A bounded preview is optional. Still serve the authorized
                // record without claiming the tips are suitable for merging.
                Err(_) => (),
            }
        }
    }
    if preview.resolution.is_some()
        && row.state == pr::State::Open
        && (preview.status != Merge::FastForward || preview.merge_base != preview.current_target)
    {
        preview.status = Merge::Stale;
        preview.resolution = None;
    }
    let text_candidate = preview.status == Merge::Conflicted
        || preview
            .limitation
            .is_some_and(|p| matches!(p.reason, Some(pr::ConflictReason::Ambiguous)));
    if text_candidate
        && merge_commit
        && features.pr_actions.merge
        && repo.actor.access >= 2
        && repo.actor.role != rv_ui::Role::Reader
    {
        // The entire set must be resolvable. A mixed text/binary change, an
        // unsupported attribute or a size limit must never offer a partial editor.
        match repo.resolution(row) {
            Ok((plan, true))
                if Some(rv_git::merge_hex(plan.ancestor).as_str())
                    == preview.merge_base.map(|id| id.as_str()) =>
            {
                preview.can_resolve = true;
            }
            Err(ReadError::Denied) => return not_found(),
            _ => (),
        }
    }
    features.pr_actions.merge &= f.maintenance().is_some_and(|h| {
        if selected.is_some()
            || preview.status == Merge::ThreeWay
            || preview.resolution.is_some()
            || preview.can_resolve
        {
            h.pr_merge_commit()
        } else {
            h.pr_merge()
        }
    });
    let gate;
    if row.state==pr::State::Open && f.maintenance().is_some() {
        let source=preview.resolution.map(|v|v.as_str()).unwrap_or(&row.src);
        gate=match workspace::merge_gate(f,slug,row,preview.versions.selected.unwrap_or(0),source){
            Some(v)=>v,None=>return unavailable(),
        };
        preview.gate=gate.as_ref();
    }
    let Some(votes) = workspace::reaction_tallies(f, slug, digest, &repo.actor, rv_ui::reactions::Kind::Pull, row.id.get())
    else { return unavailable() };
    let Some(mut page) =
        repo_pages::render_with_review(&repo.actor, slug, loc, &data, features, preview, Some(&votes))
    else {
        return not_found();
    };
    if let Some(origin)=f.maintenance().and_then(|h|h.incoming_fork(slug,&row.source,&repo.actor.visible)){
        let label=if loc==rv_ui::Locale::Ru{"Запрос из форка"}else{"Pull request from fork"};
        if let Some(at)=page.rfind("</main>"){
            page.insert_str(at,&format!("<p class=\"muted\">{label} <a href=\"/r/{origin}\">{origin}</a></p>"));
        }
    }
    if page.len() > MAX_PAGE {
        return unavailable();
    }
    match repo.authorized() {
        Some(true) => (if expired { 409 } else { 200 }, page),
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
