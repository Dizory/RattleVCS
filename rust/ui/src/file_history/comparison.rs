// SPDX-License-Identifier: MIT
//! Compare two snapshots selected from the same pinned, literal path.
use super::{Content, History, Oid, Snapshot, url};
use crate::{Locale, commit::Preview, escape, hidden, icon};
use std::fmt::Write as _;

fn target(s: &History<'_>, old: Oid<'_>, new: Oid<'_>) -> Option<String> {
    let path = url(s.repo.slug, s.branch, s.tip, s.path, None)?;
    let path = format!("{path}&base={}&rev={}", old.as_str(), new.as_str());
    (path.len() <= 4096).then_some(path)
}

pub(super) fn link(s: &History<'_>, old: Oid<'_>, new: Oid<'_>) -> Option<String> {
    target(s, old, new).map(|p| escape(&p))
}

pub(super) fn picker(l: Locale, s: &History<'_>) -> String {
    let mut choices: Vec<_> = s
        .changes
        .iter()
        .filter(|change| change.after.is_some())
        .map(|change| (change.commit.oid, change.commit.subject))
        .collect();
    let (old, new) = if let (Some(a), Some(b)) = (&s.base, &s.snapshot) {
        // A pinned revision need not itself have changed this file.
        for id in [a.oid, b.oid] {
            if !choices.iter().any(|(oid, _)| *oid == id) {
                choices.push((id, ""));
            }
        }
        (a.oid, b.oid)
    } else if let [(latest, _), (previous, _), ..] = choices.as_slice() {
        (*previous, *latest)
    } else {
        return String::new();
    };
    // A GET form submits '~' as '%7E', unlike our links.
    if target(s, old, new).is_none_or(|p| p.replace('~', "%7E").len() > 4096) {
        return String::new();
    }
    // Abbreviate only the label, and only while all visible IDs stay distinct.
    let prefix = (7..40)
        .find(|&n| {
            let mut seen = std::collections::BTreeSet::new();
            choices.iter().all(|(id, _)| seen.insert(id.short(n)))
        })
        .unwrap_or(40);
    let selector = |name: &str, key: &str, id: Oid<'_>| {
        let mut html = format!(r#"<label><span>{}</span><select name="{name}">"#, l.tr(key));
        for &(oid, subject) in &choices {
            let selected = if oid == id { " selected" } else { "" };
            write!(
                html,
                r#"<option value="{}"{selected}>{}"#,
                oid.as_str(),
                oid.short(prefix)
            )
            .unwrap();
            if !subject.is_empty() {
                write!(html, " · {}", escape(subject)).unwrap();
            }
            html.push_str("</option>");
        }
        html.push_str("</select></label>");
        html
    };
    format!(
        r#"<form class="version-picker" action="{}/history" method="get" aria-label="{}">{}{}{}{}{}{}<button class="btn" type="submit">{}</button></form>"#,
        s.repo.slug.url(),
        l.tr("history.comparison"),
        hidden("branch", s.branch),
        hidden("path", s.path),
        hidden("expected_tip", s.tip.as_str()),
        selector("base", "history.before", old),
        icon("arrow"),
        selector("rev", "history.after", new),
        l.tr("history.compare")
    )
}

fn preview(l: Locale, old: &Snapshot<'_>, new: &Snapshot<'_>, left: &str, right: &str) -> Preview {
    use Content::{Binary, Lfs, Text};
    let key = match (&old.content, &new.content) {
        (Binary, _) | (_, Binary) => "commit.binary",
        (Lfs, _) | (_, Lfs) => "commit.lfs",
        (Text(a), Text(b)) if a.len().max(b.len()) <= 128 * 1024 => {
            if a != b {
                return Preview::text(l, a, b, Some((left, right)));
            }
            if old.mode == new.mode {
                "history.same"
            } else {
                "commit.mode"
            }
        }
        _ => "commit.limited",
    };
    Preview::message(l, key)
}

pub(super) fn render(
    l: Locale,
    s: &History<'_>,
    old: &Snapshot<'_>,
    new: &Snapshot<'_>,
) -> Option<String> {
    let left = s.link(Some(old.oid))?;
    let right = s.link(Some(new.oid))?;
    let swap = link(s, new.oid, old.oid)?;
    let view = preview(l, old, new, &left, &right);
    let mut body = format!(
        r#"<section class="panel versions version-comparison" aria-labelledby="comparison-title"><header class="panel-header"><h2 id="comparison-title">{} {}</h2>"#,
        icon("commit"),
        l.tr("history.comparison")
    );
    view.counts(&mut body);
    body.push_str("</header>");
    body.push_str(&picker(l, s));
    let label = l.tr("history.swap");
    write!(
        body,
        r#"<div class="review-tools"><a class="version-before" href="{left}">{} <code>{}</code></a><a class="version-swap" href="{swap}" title="{label}" aria-label="{label}">{}{}</a><a class="version-after" href="{right}">{} <code>{}</code></a>"#,
        l.tr("history.before"), old.oid.short(12), icon("arrow"), icon("back"), l.tr("history.after"), new.oid.short(12)
    ).unwrap();
    if old.mode != new.mode {
        write!(body, "<code>{:o} → {:o}</code>", old.mode, new.mode).unwrap();
    }
    view.wrap(l, &mut body);
    body.push_str("</div>");
    view.body(l, "history.comparison", &mut body);
    body.push_str("</section>");
    Some(body)
}
