// SPDX-License-Identifier: MIT
//! Requests follow the PR across pushes. Only writers can choose another
//! reviewer. Anyone may decline their own pending request.
use super::*;

fn common(c: Chrome<'_>, slug: Slug<'_>, p: Pull<'_>, versions: Versions<'_>) -> String {
    let mut out = csrf(c.session.csrf)
        + &hidden("slug", slug.0)
        + &hidden("id", &p.id.to_string())
        + &hidden("seen", &p.comment_count.to_string());
    if let Some(n) = versions.selected {
        out.push_str(&hidden("return_revision", &n.to_string()));
    }
    out
}

pub(in crate::pr) fn event(l: Locale, request: ReviewRequest<'_>, actor: &str) -> String {
    let key = if !request.cancel {
        "pull.request_sent"
    } else if request.reviewer == actor {
        "pull.request_declined"
    } else {
        "pull.request_cancelled"
    };
    let what = l.named(key, "{user}", request.reviewer);
    format!(
        r#"<span class="pr-request-event">{}{what}</span>"#,
        icon("review")
    )
}

pub(super) fn launch(
    c: Chrome<'_>,
    p: Pull<'_>,
    slug: Slug<'_>,
    versions: Versions<'_>,
    summary: &ReviewSummary,
    controls: &Controls<'_>,
) -> String {
    if !controls.manage || versions.selected.unwrap_or(0) != versions.latest() {
        return String::new();
    }
    let actor = c.session.actor.name;
    let l = c.locale;
    let mut options = String::new();
    for name in controls.candidates.iter().take(512) {
        if actor == name
            || p.author == name
            || summary.facts.pending.contains(name)
            || ReviewRequest::new(name, false).is_none()
        {
            continue;
        }
        let again = if summary.facts.reviewed_by.contains(name) {
            format!(" · {}", l.tr("pull.request_again"))
        } else {
            String::new()
        };
        let _ = write!(options, r#"<option value="{name}">@{name}{again}</option>"#);
    }
    let setup =
        options.is_empty() && c.session.actor.role == Role::Owner && controls.candidates.is_empty();
    if options.is_empty() && !setup {
        return String::new();
    }
    let label = l.tr("pull.request_title");
    let close = l.tr("pull.verdict_cancel");
    let trigger = format!(
        r#"<button type="button" class="btn pr-request-launch" popovertarget="pr-request-popup">{}{label}</button>
        <div class="pr-review-popup" id="pr-request-popup" popover="auto" role="dialog" aria-labelledby="pr-request-title">
          <div class="pr-review-heading"><h2 id="pr-request-title">{label}</h2><button class="pr-review-close" aria-label="{close}" type="button" popovertarget="pr-request-popup" popovertargetaction="hide">{}</button></div>"#,
        icon("request-review"),
        icon("close")
    );
    if setup {
        return format!(
            r#"{trigger}<div class="pr-request-body">{}</div>
            <div class="pr-review-footer">
              <button type="button" class="btn" popovertarget="pr-request-popup" popovertargetaction="hide">{close}</button>
              <a class="btn btn-primary" href="{}/settings">{}</a>
            </div></div>"#,
            l.tr("pull.request_setup"),
            slug.url(),
            l.tr("owner.access.members")
        );
    }
    let endpoint = base(slug) + "/comment";
    let common = common(c, slug, p, versions);
    format!(
        r#"{trigger}
          <form id="pr-request-form" action="{endpoint}" method="post">{common}{}
            <div class="pr-request-body"><label for="pr-reviewer">{}</label>
              <select id="pr-reviewer" name="reviewer" required aria-describedby="pr-request-info"><option value="">{}</option>{options}</select>
              <small id="pr-request-info">{}</small></div>
            <div class="pr-review-footer">
              <button type="button" class="btn" popovertarget="pr-request-popup" popovertargetaction="hide">{close}</button>
              <button type="submit" class="btn btn-primary">{}</button>
            </div>
          </form>
        </div>"#,
        hidden("request", "ask"),
        l.tr("pull.request_person"),
        l.tr("pull.request_choose"),
        l.tr("pull.request_info"),
        l.tr("pull.request_send")
    )
}

pub(super) fn pending(
    c: Chrome<'_>,
    p: Pull<'_>,
    slug: Slug<'_>,
    versions: Versions<'_>,
    summary: &ReviewSummary,
    controls: &Controls<'_>,
) -> String {
    let pending = &summary.facts.pending;
    if p.state != State::Open || pending.is_empty() {
        return String::new();
    }
    let l = c.locale;
    let actor = c.session.actor.name;
    let own = pending.contains(actor);
    let label = if own {
        l.tr("pull.request_you")
    } else {
        l.tr("pull.request_pending")
    };
    let mut html = format!(
        r#"<details class="pr-review-pending" data-mine="{own}"><summary>{}{label}<span>{}</span>{}</summary><ul>"#,
        icon("request-review"),
        pending.len(),
        icon("jump-down")
    );
    let endpoint = base(slug) + "/comment";
    let fields = common(c, slug, p, versions) + &hidden("request", "cancel");
    for name in pending {
        let _ = write!(html, r#"<li><bdi>@{}</bdi>"#, escape(name));
        let mine = name == actor;
        if controls.manage || (mine && controls.respond) {
            let action = if mine {
                "pull.request_decline"
            } else {
                "pull.request_cancel"
            };
            let _ = write!(
                html,
                r#"<form action="{endpoint}" method="post">{fields}{}<button type="submit">{}<span class="sr-only"> @{}</span></button></form>"#,
                hidden("reviewer", name),
                l.tr(action),
                escape(name)
            );
        }
        html.push_str("</li>");
    }
    html + "</ul></details>"
}
