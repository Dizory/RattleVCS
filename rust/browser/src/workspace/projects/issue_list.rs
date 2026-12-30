// SPDX-License-Identifier: MIT
//! Project scope for a collaboration list, read inside the same gated snapshot.
use super::*;
use rv_ui::{
    collab_view::Number,
    issue_projects::{Filters, Label, Listing},
};

const ISSUES: usize = 512;

fn id(s: &str) -> Option<Number> {
    Number::new(s.parse::<u32>().ok().filter(|n| *n <= i32::MAX as u32)?)
}

pub(in crate::workspace) fn load(
    db: &Db,
    slug: &str,
    attached: bool,
    filters: Filters,
) -> Option<Listing> {
    let args = [T(slug)];
    let members = store::query::<1>(db, "SELECT username FROM main.users u WHERE role='owner' OR EXISTS
            (SELECT 1 FROM main.repo_grants g WHERE g.username=u.username AND g.slug=?1) ORDER BY username",
        &args, 512).ok()?.into_iter().map(|[name]| name).collect();
    let mut list = Listing {
        filters,
        members,
        ..Listing::default()
    };
    if !attached {
        return Some(list);
    }
    let labels = store::query::<3>(
        db,
        "SELECT id,name,color FROM ws.labels WHERE slug=?1 ORDER BY name",
        &args,
        48,
    )
    .ok()?;
    list.labels = labels
        .into_iter()
        .map(|[key, name, color]| {
            Some(Label {
                id: id(&key)?,
                name,
                color,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    for [issue, assignee] in store::query::<2>(db,
        "SELECT t.issue,t.assignee FROM ws.tickets t JOIN main.issues i ON t.slug=i.slug AND t.issue=i.number
         WHERE t.slug=?1 AND t.assignee<>''", &args, ISSUES).ok()?
    {
        list.rows.entry(id(&issue)?).or_default().assignee = assignee;
    }
    for [issue, label] in store::query::<2>(
        db,
        "SELECT t.issue,t.label FROM ws.tags t JOIN ws.labels l ON t.slug=l.slug AND t.label=l.id
         JOIN main.issues i ON t.slug=i.slug AND t.issue=i.number WHERE t.slug=?1",
        &args,
        ISSUES * 8,
    )
    .ok()?
    {
        list.rows
            .entry(id(&issue)?)
            .or_default()
            .labels
            .push(id(&label)?);
    }
    Some(list)
}
