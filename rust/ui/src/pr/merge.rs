// SPDX-License-Identifier: MIT
//! Native confirmations for the exact reviewed pair and proposed tree.
use super::*;

fn pinned_fields(c: Chrome<'_>, s: PullDetail<'_>, src: Oid<'_>, dst: Oid<'_>,
                 ancestor: Oid<'_>, tree: Oid<'_>) -> String {
    let mut fields = csrf(c.session.csrf)
        + &hidden("slug", s.repo.slug.0)
        + &hidden("id", &s.pull.id.to_string())
        + &revision_field(s.comparison.versions.selected);
    for (name, id) in [
        ("expected_source", src), ("expected_target", dst),
        ("expected_ancestor", ancestor), ("expected_tree", tree),
    ] {
        fields.push_str(&hidden(name, id.as_str()));
    }
    fields
}

pub(super) fn confirmation(c: Chrome<'_>, s: PullDetail<'_>, src: Oid<'_>, dst: Oid<'_>) -> String {
    let x = s.comparison;
    let (Some(ancestor), Some(tree)) = (x.merge_base, x.merge_tree) else {
        return String::new();
    };
    if x.versions.selected.unwrap_or(0) != x.versions.latest()
        || src == dst
        || s.pull.source == s.pull.target
        || [src, dst].contains(&ancestor)
        || [src, dst, ancestor].contains(&tree)
        || !x.behind.is_some_and(|n| n > 0)
        || !x.ahead.is_some_and(|n| n > 0)
        || !x.conflicts.is_empty()
        || x.conflict_count.unwrap_or(0) > 0
        || x.conflict_reason.is_some()
        || x.conflicts_truncated
        || x.merge_conflict
        || x.limitation.is_some()
    {
        return String::new();
    }
    let l = c.locale;
    let p = s.pull;
    let slug = s.repo.slug;
    let url = base(slug);
    let fields = pinned_fields(c,s,src,dst,ancestor,tree);
    let prefix = l
        .text("pull.merge_default")
        .replace("{number}", &p.id.to_string());
    let mut subject = format!("{prefix} {} {}", l.text("pull.merge_origin"), p.source);
    if subject.chars().count() > 128 {
        subject = prefix;
    }
    let target = format!(r#"<code class="compare-name">{}</code>"#, escape(p.target));
    let source = format!(r#"<code class="compare-name">{}</code>"#, escape(p.source));
    let effect = l.tr("pull.merge_destination").replace("{target}", &target);
    let keep = l.tr("pull.ff_keep").replace("{source}", &source);
    let incoming = review_url(&link(slug, p.id), x.versions.selected) + "/incoming";
    format!(
        r#"<details class="pr-create-merge" name="pr-confirmation">
        <summary class="btn btn-primary"><span>{} {}</span><span>{} {}</span></summary>
        <form id="pull-merge-commit" action="{url}/merge-commit" method="post">{fields}
          <label for="pr-subject">{}</label>
          <input type="text" name="subject" id="pr-subject" required pattern=".*\S.*" maxlength="128" value="{}" autocomplete="off">
          <label for="pr-description">{}</label>
          <textarea name="description" rows="2" maxlength="256" id="pr-description">{}</textarea>
          <p id="pr-merge-effect">{effect} {keep}</p>
          <button type="submit" class="btn btn-primary" aria-describedby="pr-merge-effect">{}</button>
        </form></details>
        <details class="pr-branch-update" name="pr-confirmation">
        <summary class="btn"><span>{} {}</span><span>{} {}</span></summary>
        <form id="pull-update-branch" action="{url}/update-branch" method="post">{fields}
          <div class="pr-update-flow">{} <span>{target} <code title="{}">{}</code></span>
            <span>{} {source} <code title="{}">{}</code></span></div>
          <p id="pr-update-effect">{}</p>
          <a href="{incoming}">{}</a>
          <button type="submit" class="btn btn-primary" aria-describedby="pr-update-effect">{}</button>
        </form></details>"#,
        icon("merged"),
        l.tr("pull.merge_commit"),
        icon("close"),
        l.tr("pull.merge_cancel"),
        l.tr("pull.merge_subject"),
        escape(&subject),
        l.tr("pull.merge_description"),
        escape(p.title),
        l.tr("pull.ff_confirm"),
        icon("branch"),
        l.tr("pull.branch_update"),
        icon("close"),
        l.tr("pull.merge_cancel"),
        l.tr("pull.branch_update_from"),
        dst.as_str(),
        dst.short(8),
        l.tr("pull.branch_update_into"),
        src.as_str(),
        src.short(8),
        l.tr("pull.branch_update_effect"),
        l.tr("pull.branch_update_diff"),
        l.tr("pull.branch_update_confirm"),
    )
}

pub(super) fn squash_confirmation(c: Chrome<'_>, s: PullDetail<'_>, src: Oid<'_>, dst: Oid<'_>, status: Merge) -> String {
    let x = s.comparison;
    let tree = match status {
        Merge::FastForward if x.merge_base == Some(dst) && x.behind == Some(0) => x.source_tree,
        Merge::ThreeWay if x.behind.is_some_and(|n| n > 0) => x.merge_tree,
        _ => None,
    };
    let (Some(ancestor), Some(tree)) = (x.merge_base, tree) else { return String::new(); };
    if x.versions.selected.unwrap_or(0) != x.versions.latest()
        || src == dst || src == ancestor || s.pull.source == s.pull.target
        || [src,dst,ancestor].contains(&tree) || !x.ahead.is_some_and(|n| n > 0)
        || !x.conflicts.is_empty() || x.conflict_count.unwrap_or(0) > 0
        || x.conflict_reason.is_some() || x.conflicts_truncated || x.merge_conflict || x.limitation.is_some()
    {
        return String::new();
    }
    let l = c.locale;
    let url = base(s.repo.slug);
    let fields = pinned_fields(c,s,src,dst,ancestor,tree);
    let target = format!(r#"<code class="compare-name">{}</code>"#, escape(s.pull.target));
    let summary = workspace::bilingual(l,"Объединить в один коммит","Squash and merge");
    let effect = workspace::bilingual(l,"Опубликовать изменения одним коммитом в {target}.","Publish the changes as one commit on {target}.").replace("{target}", &target);
    let subject = workspace::bilingual(l,"Объединение запроса #{number}","Squash pull request #{number}").replace("{number}", &s.pull.id.to_string());
    format!(r#"<details class="pr-squash" name="pr-confirmation">
        <summary class="btn"><span>{} {summary}</span><span>{} {}</span></summary>
        <form id="pull-squash" action="{url}/squash" method="post">{fields}
          <label for="pr-squash-subject">{}</label>
          <input type="text" name="subject" id="pr-squash-subject" required pattern=".*\S.*" maxlength="128" value="{}" autocomplete="off">
          <label for="pr-squash-description">{}</label>
          <textarea name="description" rows="2" maxlength="256" id="pr-squash-description">{}</textarea>
          <p id="pr-squash-effect">{effect}</p>
          <button type="submit" class="btn btn-primary" aria-describedby="pr-squash-effect">{}</button>
        </form></details>"#,
        icon("merged"),icon("close"),l.tr("pull.merge_cancel"),l.tr("pull.merge_subject"),
        escape(&subject),l.tr("pull.merge_description"),escape(s.pull.title),l.tr("pull.ff_confirm"))
}

/// The commands use only restricted branch names from the reviewed pair.
/// Never interpolate a title, a conflicted path, or a proposed shell command.
pub(super) fn instructions(l: Locale, s: PullDetail<'_>) -> String {
    let Some(target) = s.target_oid else {
        return String::new();
    };
    let name = s.pull.source;
    if !name
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(&c))
    {
        return String::new();
    }
    let branch = escape(name);
    let summary = if s.comparison.status == Merge::Unsupported {
        "pull.merge_local_check"
    } else {
        "pull.resolve_locally"
    };
    format!(
        r#"<details class="pr-resolve">
      <summary>{}</summary>
      <p>{}</p>
      <pre><code>git fetch origin
git switch {branch}
git merge --no-commit --no-ff {}</code></pre>
      <p>{}</p>
      <pre><code>git commit
git push origin {branch}</code></pre>
      <p>{}</p></details>"#,
        l.tr(summary),
        l.tr("pull.resolve_start"),
        target.as_str(),
        l.tr("pull.resolve_files"),
        l.tr("pull.resolve_review")
    )
}
