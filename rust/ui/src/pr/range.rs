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

fn shortcut(versions: Versions<'_>) -> Option<ReviewTab> {
    let start = versions.last_review?;
    if versions.selected != Some(versions.latest()) {
        return None;
    }
    // A reviewer normally wants changes to the proposed work first.
    // If only the base advanced, go directly to that branch.
    let source = [true, false]
        .into_iter()
        .find(|&side| tip(versions, start, side).is_some())?;
    Some(ReviewTab::Range { start, source })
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
