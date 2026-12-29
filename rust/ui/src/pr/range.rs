// SPDX-License-Identifier: MIT
//! A review shortcut is personal. Its destination is a stable comparison of
//! two recorded versions, so sharing it never depends on the next viewer.
use super::*;

pub(super) fn tip(versions: Versions<'_>, start: u32, source: bool) -> Option<Oid<'_>> {
    let end = versions.selected?;
    if start >= end || end > versions.latest() {
        return None;
    }
    versions
        .updates
        .get(start as usize..end as usize)?
        .iter()
        .rev()
        .find(|update| update.source == source)
        .map(|update| update.tip)
}

/// Always compare in publication order, even when the viewer starts from
/// the older snapshot and picks a newer one. A target-only interval points
/// straight at that branch. No arbitrary Git names enter the URL.
fn comparison(versions: Versions<'_>, start: u32) -> Option<ReviewTab> {
    let source = [true, false]
        .into_iter()
        .find(|&side| tip(versions, start, side).is_some())?;
    Some(ReviewTab::Range { start, source })
}

fn shortcut(versions: Versions<'_>) -> Option<ReviewTab> {
    if versions.selected != Some(versions.latest()) {
        return None;
    }
    comparison(versions, versions.last_review?)
}

pub(super) fn between(base: &str, versions: Versions<'_>, left: u32, right: u32) -> Option<String> {
    let end = Some(left.max(right));
    let tab = comparison(
        Versions {
            selected: end,
            ..versions
        },
        left.min(right),
    )?;
    Some(tab.at(&review_url(base, end)))
}

pub(super) fn choice(l: Locale, base: &str, versions: Versions<'_>, other: u32) -> String {
    let selected = versions.selected.unwrap_or(0);
    let Some(href) = between(base, versions, selected, other) else {
        return String::new();
    };
    let label = l.tr("pull.range_compare");
    let name = |n| tabs::revision_label(l, (n != 0).then_some(n));
    let from = name(selected.min(other));
    let to = name(selected.max(other));
    format!(
        r#"<a class="pr-version-compare" href="{href}" aria-label="{label} · {from} → {to}">{label}</a>"#
    )
}

pub(super) fn link(l: Locale, base: &str, versions: Versions<'_>) -> String {
    let Some(tab) = shortcut(versions) else {
        return String::new();
    };
    let href = tab.at(&review_url(base, versions.selected));
    format!(
        r#"<a class="pr-since-review" href="{href}">{}{}</a>"#,
        icon("compare"),
        l.tr("pull.since_review")
    )
}

pub(super) fn scope(
    l: Locale,
    reviewed: &str,
    versions: Versions<'_>,
    p: Pull<'_>,
    data: &compare::Review<'_>,
    start: u32,
    source: bool,
) -> String {
    let mut links = format!(
        r#"<nav class="pr-scope-links" aria-label="{}"><a href="{reviewed}/files">{}</a>"#,
        l.tr("pull.range_title"),
        l.tr("pull.update_all")
    );
    for (side, key, name) in [
        (true, "code.source_branch", p.source),
        (false, "pull.target_branch", p.target),
    ] {
        if tip(versions, start, side).is_none() {
            continue;
        }
        let current = if side == source {
            r#" aria-current="page""#
        } else {
            ""
        };
        let href = ReviewTab::Range {
            start,
            source: side,
        }
        .at(reviewed);
        let _ = write!(
            links,
            r#"<a href="{href}" title="{}"{current}>{}</a>"#,
            escape(name),
            l.tr(key)
        );
    }
    links.push_str("</nav>");
    let before = tabs::revision_label(l, (start > 0).then_some(start));
    let after = tabs::revision_label(l, versions.selected);
    format!(
        r#"<div class="pr-scope pr-range">{links}
          <div class="pr-pair"><span>{before} → {after}</span>
            <bdi class="compare-name">{}</bdi>
            <span><code title="{}">{}</code> → <code title="{}">{}</code></span>
          </div></div>"#,
        escape(if source { p.source } else { p.target }),
        data.base.tip.as_str(),
        data.base.tip.short(8),
        data.head.tip.as_str(),
        data.head.tip.short(8)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_offers_exactly_one_chronological_link_for_each_other_version() {
        let tip = Oid::from_git("1234567890123456789012345678901234567890").unwrap();
        let delta = Update {
            tip,
            source: false,
            kind: UpdateKind::Push,
        };
        let mut updates = [delta; 32];
        updates[14].source = true;
        let mut versions = Versions {
            updates: &updates,
            ..Default::default()
        };
        for selected in 0..=32 {
            versions.selected = (selected > 0).then_some(selected);
            for other in 0..=32 {
                let url = between("pr", versions, selected, other);
                assert_eq!(url, between("pr", versions, other, selected));
                let action = choice(Locale::En, "pr", versions, other);
                if selected == other {
                    assert_eq!(url, None);
                    assert!(action.is_empty());
                    continue;
                }
                let start = selected.min(other);
                let end = selected.max(other);
                let branch = if start < 15 && end >= 15 {
                    "source"
                } else {
                    "target"
                };
                let from = if start == 0 {
                    "original".to_owned()
                } else {
                    start.to_string()
                };
                let exact = format!("pr/revisions/{end}/since/{from}/{branch}");
                assert_eq!(url.as_ref(), Some(&exact));
                assert!(action.contains(&exact) && action.contains("aria-label="));
            }
        }
        assert_eq!(between("pr", versions, 0, 33), None);
        assert_eq!(between("pr", versions, u32::MAX, 17), None);
    }

    #[test]
    fn interval_uses_the_last_change_of_each_branch_and_does_not_move_with_future_updates() {
        let a = Oid::from_git("1111111111111111111111111111111111111111").unwrap();
        let b = Oid::from_git("2222222222222222222222222222222222222222").unwrap();
        let c = Oid::from_git("3333333333333333333333333333333333333333").unwrap();
        let proposed = Update {
            tip: a,
            source: true,
            kind: UpdateKind::Push,
        };
        let base = Update {
            tip: b,
            source: false,
            ..proposed
        };
        let later = Update {
            tip: c,
            kind: UpdateKind::BranchUpdate,
            ..proposed
        };
        let all = Versions {
            selected: Some(3),
            updates: &[proposed, base, later],
            last_review: Some(0),
        };
        let old = Versions {
            selected: Some(2),
            ..all
        };
        assert_eq!(tip(old, 0, true), Some(a));
        assert_eq!(tip(old, 1, true), None);
        assert_eq!(tip(old, 1, false), Some(b));
        assert_eq!(shortcut(old), None);
        assert_eq!(tip(all, 0, true), Some(c));
        assert_eq!(tip(all, 2, false), None);
        assert_eq!(shortcut(all).unwrap().at("pr"), "pr/since/original/source");
        let target = Versions {
            updates: &all.updates[..2],
            last_review: Some(1),
            ..old
        };
        assert_eq!(shortcut(target).unwrap().at("pr"), "pr/since/1/target");
        for last_review in [None, Some(3), Some(4), Some(u32::MAX)] {
            assert_eq!(shortcut(Versions { last_review, ..all }), None);
        }
        assert_eq!(
            tip(
                Versions {
                    selected: Some(u32::MAX),
                    ..all
                },
                0,
                true
            ),
            None
        );
    }
}
