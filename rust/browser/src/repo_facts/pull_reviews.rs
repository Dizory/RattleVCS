// SPDX-License-Identifier: MIT
//! Compute the current decision before filtering, sorting or paging PRs.
//! Reuse one owner journal for the selected repository. Ordinary threads
//! don't require history reads, and at most one PR's text is held at a time.
use super::*;

/// Names only, scoped to the current repository. The overview and the
/// write transaction use the same eligibility check. It conveys no grant.
pub(super) fn candidates(db: &Db, slug: &str, actor: &str, author: &str) -> Option<Vec<String>> {
    let names = rows(
        db,
        b"SELECT u.username FROM main.users u LEFT JOIN main.repo_grants g \
          ON g.slug=?1 AND g.username=u.username \
          WHERE (u.role='owner' OR g.level IN ('viewer','contributor')) \
          AND u.username<>?2 AND u.username<>?3 ORDER BY u.username LIMIT 513\0",
        &[T(slug), T(actor), T(author)],
        512,
        |s| text(s, 0, 64),
    )?;
    Some(
        names
            .into_iter()
            .filter(|name| pr::ReviewRequest::new(name, false).is_some())
            .collect(),
    )
}

pub(super) fn attach(
    db: &Db,
    slug: &str,
    pulls: &mut [Pull],
    fence: Option<&volume::Fence>,
) -> Option<()> {
    if pulls.is_empty() {
        return Some(());
    }
    let ids = if pulls.iter().any(|row| row.count > 0) {
        rows(
            db,
            b"SELECT DISTINCT pr_number FROM main.pull_request_comments \
              WHERE slug=?1 AND substr(body,1,length(?2))=?2 ORDER BY pr_number LIMIT 257\0",
            &[T(slug), T(pr::REVIEW_PREFIX)],
            MAX_PULLS,
            |s| num(s, 0),
        )?
    } else {
        Vec::new()
    };
    project(db, slug, pulls, fence, Some(&ids))
}

/// The authenticated catalogue already holds the owner gate and has checked
/// this exact repository grant. Only load threads where this account was
/// actually asked. A later decline, cancellation or review consumes the ask.
pub(crate) fn inbox(db: &Db, f: &volume::Fence, name: &str) -> Option<Vec<Pull>> {
    let Some(request) = pr::ReviewRequest::new(name, false) else {
        return Some(Vec::new());
    };
    let mut pulls = rows(
        db,
        format!(
            "{PULL} WHERE p.slug=?1 AND p.status='open' AND p.number IN \
            (SELECT pr_number FROM main.pull_request_comments WHERE slug=?1 AND body=?2) \
            ORDER BY p.number DESC LIMIT {}\0",
            MAX_PULLS + 1
        )
        .as_bytes(),
        &[T(&f.slug), T(&request.body())],
        MAX_PULLS,
        get_pull,
    )?;
    if !pulls.is_empty() {
        project(db, &f.slug, &mut pulls, Some(f), None)?;
        pulls.retain(|p| p.reviews.as_ref().is_some_and(|r| r.pending.contains(name)));
    }
    Some(pulls)
}

fn project(
    db: &Db,
    slug: &str,
    pulls: &mut [Pull],
    fence: Option<&volume::Fence>,
    with_notes: Option<&[Number]>,
) -> Option<()> {
    let records = fence
        .filter(|f| f.slug == slug)
        .and_then(|f| f.maintenance()?.published_moves(f));
    for row in pulls {
        // Link the list to a specific witnessed update. A subsequent push
        // cannot turn this URL into a confirmation for a different version.
        let versions = records
            .as_deref()
            .and_then(|r| repo_pull_versions::versions(row, r));
        if with_notes.is_some_and(|ids| ids.binary_search(&row.id).is_err()) {
            row.reviews = Some(pr::ReviewFacts {
                version: versions
                    .as_deref()
                    .and_then(|history| history.last().map(|v| v.number)),
                status: Some(pr::ReviewStatus::None),
                ..Default::default()
            });
            continue;
        }
        // Never project a partial timeline onto the current version.
        if row.count > 128 {
            continue;
        }
        let notes = pull_comments(db, slug, i64::from(row.id.get()), None, 128)?;
        if notes.len() != row.count as usize {
            return None;
        }
        let pin = versions
            .as_deref()
            .and_then(|versions| match versions.last() {
                Some(v) => pr::ReviewPin::new(v.number, &v.source, &v.target),
                None => pr::ReviewPin::new(0, &row.src, &row.dst),
            });
        let comments: Vec<_> = notes.iter().map(repo_pages::pull_comment).collect();
        let mut facts = pr::ReviewSummary::new(&row.author, pin, &comments).facts;
        if row.state != pr::State::Open {
            facts.pending.clear();
        }
        row.reviews = Some(facts);
    }
    Some(())
}
