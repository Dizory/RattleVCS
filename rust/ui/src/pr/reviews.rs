// SPDX-License-Identifier: MIT
//! Server-rendered, revision-scoped pull request reviews.
use super::*;
mod requests;
pub(super) use requests::event as request_event;

pub(crate) fn inbox(c: Chrome<'_>, slug: Slug<'_>, pulls: &[Pull<'_>]) -> String {
    let l = c.locale;
    let actor = c.session.actor.name;
    let mut count = 0;
    let mut rows = String::new();
    for &pull in pulls {
        if pull.state != State::Open
            || pull.author == actor
            || !pull.reviews.is_some_and(|r| r.pending.contains(actor))
        {
            continue;
        }
        count += 1;
        if count <= 5 {
            rows.push_str(&format!(
                r#"<li><a class="repo-row" href="{}">{}<span class="record"><span class="review-subject">{}</span><span class="record-meta">{} #{} · @{}</span></span><span class="row-arrow">{}</span></a></li>"#,
                current_url(slug, pull, true),
                icon("pull"),
                escape(pull.title),
                slug.0,
                pull.id,
                escape(pull.author),
                icon("chevron"),
            ));
        }
    }
    if rows.is_empty() {
        return String::new();
    }
    format!(
        r#"<section class="panel review-inbox" aria-labelledby="incoming-reviews"><header class="panel-header"><h2 id="incoming-reviews">{} <span class="count">{count}</span></h2><a href="{}?q=review-requested%3A%40me">{}</a></header><ul class="repo-list">{rows}</ul></section>"#,
        l.tr("wb.filter.review_requested"),
        base(slug),
        l.tr("repos.review_all"),
    )
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ReviewFailure {
    Changed,
    Full,
    Invalid,
}

/// Show unsaved text only in this response. The link reopens an authorized
/// GET, never a form which might repeat an approval on a different commit.
pub fn review_recovery(
    c: Chrome<'_>,
    repo: RepoChrome<'_>,
    pull: Pull<'_>,
    latest: Option<u32>,
    failure: ReviewFailure,
    text: &str,
) -> Result<String, Denial> {
    if !c.visible_repos.contains(&repo.slug) {
        return Err(Denial::UnknownRepository);
    }
    let l = c.locale;
    let title = l.text("pull.draft_title");
    let reason = l.tr(match failure {
        ReviewFailure::Changed => "pull.draft_changed",
        ReviewFailure::Full => "pull.draft_full",
        ReviewFailure::Invalid => "pull.draft_invalid",
    });
    let selected = latest.filter(|&n| pull.state == State::Open && (1..=32).contains(&n));
    let back = review_url(&link(repo.slug, pull.id), selected);
    let label = l.tr(if selected.is_some() {
        "pull.verdict_latest"
    } else {
        "pull.draft_back"
    });
    let draft = if text.trim().is_empty() {
        String::new()
    } else {
        // HTML removes one leading newline immediately after <textarea>.
        format!(
            r#"<label for="pr-review-draft">{}</label>
            <textarea id="pr-review-draft" dir="auto" readonly rows="6" aria-describedby="pr-draft-copy">
{}</textarea>
            <small id="pr-draft-copy">{}</small>"#,
            l.tr("pull.draft_label"),
            escape(text),
            l.tr("pull.draft_copy"),
        )
    };
    let body = heading(l, repo, pull)
        + &format!(
            r#"<section class="pr-draft-recovery" aria-labelledby="pr-draft-heading">
        <h2 id="pr-draft-heading">{}{}</h2><p>{reason}</p>{draft}
        <a class="btn" href="{back}">{label}{}</a></section>"#,
            icon("review"),
            escape(title),
            icon("arrow")
        );
    let scope = RepoChrome {
        active: RepoTab::Pulls,
        detail: true,
        ..repo
    };
    Ok(document(
        l,
        title,
        &shell_at(c, Active::Repos, Some(scope), &body, Some(&back)),
    ))
}

#[derive(Default)]
pub(super) struct Controls<'a> {
    pub submit: bool,
    pub respond: bool,
    pub manage: bool,
    pub candidates: &'a [String],
}

impl ReviewKind {
    fn label(self) -> &'static str {
        match self {
            Self::Comment => "pull.verdict_commented",
            Self::Approve => "pull.verdict_approved",
            Self::Changes => "pull.verdict_changes",
            Self::Withdraw => "pull.verdict_withdrawn",
        }
    }

    fn icon(self) -> &'static str {
        match self {
            Self::Comment => "review-comment",
            Self::Approve => "approved",
            Self::Changes => "changes-needed",
            Self::Withdraw => "back",
        }
    }
}

fn status_kind(status: ReviewStatus) -> Option<ReviewKind> {
    match status {
        ReviewStatus::Approved => Some(ReviewKind::Approve),
        ReviewStatus::Changes => Some(ReviewKind::Changes),
        ReviewStatus::Commented => Some(ReviewKind::Comment),
        ReviewStatus::None => None,
    }
}

pub(super) fn badge(l: Locale, status: Option<ReviewStatus>) -> String {
    let Some(kind) = status.and_then(status_kind) else {
        return String::new();
    };
    format!(
        r#"<span class="pr-verdict" data-verdict="{}">{}{}</span>"#,
        kind.value(),
        icon(kind.icon()),
        l.tr(kind.label())
    )
}

pub(super) fn list_status(c: Chrome<'_>, p: Pull<'_>) -> String {
    let Some(facts) = p.reviews else {
        return String::new();
    };
    let mut html = badge(c.locale, facts.status);
    if p.state == State::Open && !facts.pending.is_empty() {
        let own = facts.pending.contains(c.session.actor.name);
        let label = if own {
            c.locale.tr("pull.request_you")
        } else {
            c.locale.tr("pull.request_pending")
        };
        let _ = write!(
            html,
            r#"<span class="pr-request-badge" data-mine="{own}">{}{label}</span>"#,
            icon("request-review")
        );
    }
    html
}

pub(super) fn event(
    l: Locale,
    repo: RepoChrome<'_>,
    base: &str,
    note: ReviewNote<'_>,
    versions: Versions<'_>,
) -> String {
    let latest = versions.latest();
    let kind = note.kind;
    let version = note.pin.version;
    let revision = (version > 0).then_some(version);
    let muted = if version < latest { " is-previous" } else { "" };
    let label = tabs::revision_label(l, revision);
    let tag = format!(r#"{label} <code>{}</code>"#, &note.pin.source[..8]);
    let link = if repo.features.compare && !repo.features.large && version <= latest {
        format!(
            r#"<a href="{}/files">{tag}</a>"#,
            review_url(base, revision)
        )
    } else {
        tag
    };
    let mut delta = String::new();
    if repo.features.compare
        && !repo.features.large
        && version < latest
        && kind != ReviewKind::Withdraw
    {
        if let Some(href) = range::between(base, versions, version, latest) {
            let _ = write!(
                delta,
                r#"<a class="pr-after-review" href="{href}">{}</a>"#,
                l.tr("pull.range_after")
            );
        }
    }
    let mut html = format!(
        r#"<div class="pr-review-event{muted}" data-verdict="{}"><span>{}{}</span>{link}{delta}</div>"#,
        kind.value(),
        icon(kind.icon()),
        l.tr(kind.label())
    );
    if !note.text.is_empty() {
        html.push_str(&comment_markdown::pull_reply(note.text, repo.slug, l));
    }
    html
}

fn fields(c: Chrome<'_>, slug: Slug<'_>, p: Pull<'_>, pin: ReviewPin<'_>) -> String {
    csrf(c.session.csrf)
        + &hidden("slug", slug.0)
        + &hidden("id", &p.id.to_string())
        + &hidden("seen", &p.comment_count.to_string())
        + &hidden("review_version", &pin.version.to_string())
        + &hidden("source_oid", pin.source)
        + &hidden("target_oid", pin.target)
}

fn option(l: Locale, kind: ReviewKind, title: &str, description: &str) -> String {
    let checked = if kind == ReviewKind::Comment {
        " checked"
    } else {
        ""
    };
    format!(
        r#"<label class="pr-verdict-option" data-verdict="{}"><input type="radio" name="verdict" value="{}"{checked}><span>{}<small>{}</small></span></label>"#,
        kind.value(),
        kind.value(),
        l.tr(title),
        l.tr(description)
    )
}

fn compose(
    c: Chrome<'_>,
    slug: Slug<'_>,
    p: Pull<'_>,
    pin: ReviewPin<'_>,
    decided: bool,
) -> String {
    let l = c.locale;
    let own = p.author.eq_ignore_ascii_case(c.session.actor.name);
    let title = l.tr("pull.verdict_submit_title");
    let caption = l.tr("pull.verdict_open");
    let endpoint = base(slug) + "/comment";
    let common = fields(c, slug, p, pin);
    let close = l.tr("pull.verdict_cancel");
    let revision = tabs::revision_label(l, (pin.version > 0).then_some(pin.version));
    let choice = if own {
        format!(
            r#"{}<p class="pr-verdict-help">{}</p>"#,
            hidden("verdict", "comment"),
            l.tr("pull.verdict_own")
        )
    } else {
        let comment = option(
            l,
            ReviewKind::Comment,
            "pull.verdict_comment",
            if decided {
                "pull.verdict_retain"
            } else {
                "pull.verdict_comment_info"
            },
        );
        let approve = option(
            l,
            ReviewKind::Approve,
            "pull.verdict_approve",
            "pull.verdict_approve_info",
        );
        let changes = option(
            l,
            ReviewKind::Changes,
            "pull.verdict_request",
            "pull.verdict_request_info",
        );
        format!(
            r#"<fieldset><legend class="sr-only">{}</legend>{comment}{approve}{changes}</fieldset>"#,
            l.tr("pull.verdict_choice")
        )
    };
    let required = if own { " required" } else { "" };
    let placeholder = l.tr("pull.verdict_placeholder");
    let submit = l.tr("pull.verdict_submit");
    let mut html = format!(
        r#"<button type="button" class="btn btn-primary pr-review-launch" popovertarget="pr-review-popup">{}{caption}</button>
        <div class="pr-review-popup" id="pr-review-popup" popover="auto" role="dialog" aria-labelledby="pr-review-title">
          <div class="pr-review-heading"><h2 id="pr-review-title">{title}</h2><button class="pr-review-close" aria-label="{close}" type="button" popovertarget="pr-review-popup" popovertargetaction="hide">{}</button></div>
          <form id="pr-review-form" method="post" action="{endpoint}">{common}
            <div class="pr-review-draft"><label for="pr-review-text">{revision} <code>{}</code></label>
              <textarea name="body" id="pr-review-text" rows="4" autofocus maxlength="800" dir="auto" placeholder="{placeholder}" aria-describedby="pr-review-limit"{required}></textarea>
              <small id="pr-review-limit">{}</small></div>
            {choice}
            <div class="pr-review-footer">
              <button type="button" class="btn pr-review-cancel" popovertarget="pr-review-popup" popovertargetaction="hide">{close}</button>
              <button type="button" class="btn btn-primary pr-review-disabled" disabled>{submit}</button>
              <button type="submit" class="btn btn-primary pr-review-submit">{submit}</button>
            </div>
          </form>"#,
        icon("review"),
        icon("close"),
        &pin.source[..8],
        l.tr("pull.verdict_limit")
    );
    if decided && !own {
        let _ = write!(
            html,
            r#"<details class="pr-review-withdraw"><summary>{}</summary>
            <form action="{endpoint}" method="post">{common}{}<span>{}</span>
            <button type="submit" class="btn">{}</button></form></details>"#,
            l.tr("pull.verdict_withdraw"),
            hidden("verdict", "withdraw"),
            l.tr("pull.verdict_withdraw_info"),
            l.tr("pull.verdict_confirm")
        );
    }
    html + "</div>"
}

fn people(
    c: Chrome<'_>,
    p: Pull<'_>,
    url: &str,
    versions: Versions<'_>,
    summary: &ReviewSummary,
) -> String {
    let l = c.locale;
    let version = versions.selected.unwrap_or(0);
    let old = version < versions.latest();
    let mut html = String::new();
    if summary.reviewers.is_empty() && (p.state != State::Open || summary.facts.pending.is_empty())
    {
        let key = if old {
            "pull.verdict_prior"
        } else if summary.other_versions > 0 {
            "pull.verdict_new"
        } else {
            "pull.verdict_empty"
        };
        let _ = write!(
            html,
            r#"<span class="pr-review-empty">{}{}</span>"#,
            icon("review"),
            l.tr(key)
        );
    } else if !summary.reviewers.is_empty() {
        let main = badge(l, summary.facts.status);
        let count = l.named(
            "pull.verdict_people",
            "{count}",
            &summary.reviewers.len().to_string(),
        );
        let scope = if old {
            format!(
                r#"<span class="pr-review-prior">{}</span>"#,
                tabs::revision_label(l, versions.selected)
            )
        } else {
            String::new()
        };
        let _ = write!(
            html,
            r#"<details class="pr-review-people"><summary>{main}{scope}<span class="pr-review-count">{count}</span>{}</summary><ul>"#,
            icon("jump-down")
        );
        let target = if p.state == State::Open && !old {
            review_url(url, versions.selected)
        } else {
            url.to_owned()
        };
        for (actor, review) in &summary.reviewers {
            let kind = review.kind;
            let (_, href) = list_search::Section::Pulls.target(&target, review.number);
            let _ = write!(
                html,
                r#"<li><a href="{href}" data-verdict="{}">{}<bdi>{}</bdi><span>{}</span>{}</a></li>"#,
                kind.value(),
                icon(kind.icon()),
                escape(actor),
                l.tr(kind.label()),
                time(review.created)
            );
        }
        html.push_str("</ul></details>");
    }
    if old && p.state == State::Open {
        let latest = versions.latest();
        let _ = write!(
            html,
            r#"<a class="pr-review-latest" href="{url}/revisions/{latest}">{}{}</a>"#,
            l.tr("pull.verdict_latest"),
            icon("arrow")
        );
    }
    html
}

pub(super) fn bar(
    c: Chrome<'_>,
    slug: Slug<'_>,
    p: Pull<'_>,
    versions: Versions<'_>,
    summary: &ReviewSummary,
    pin: ReviewPin<'_>,
    controls: Controls<'_>,
) -> String {
    let writable = controls.submit
        && p.state == State::Open
        && p.comment_count < 128
        && pin.source != pin.target
        && pin.version == versions.latest()
        && pin.version == versions.selected.unwrap_or(0)
        && summary.facts.status.is_some();
    if !writable
        && summary.facts.reviewed_by.is_empty()
        && (p.state != State::Open || summary.facts.pending.is_empty())
    {
        return String::new();
    }
    let old = pin.version < versions.latest();
    let style = if old { " is-previous" } else { "" };
    let url = link(slug, p.id);
    let pending = requests::pending(c, p, slug, versions, summary, &controls);
    let since = if p.state == State::Open {
        range::link(c.locale, &url, versions)
    } else {
        String::new()
    };
    let picker = requests::launch(c, p, slug, versions, summary, &controls);
    let mut html = format!(
        r#"<div class="pr-review-bar{style}"><div class="pr-review-results">{}{pending}{since}</div><div class="pr-review-controls">{picker}"#,
        people(c, p, &url, versions, summary)
    );
    if writable {
        let decided = summary
            .reviewers
            .get(c.session.actor.name)
            .is_some_and(|r| matches!(r.kind, ReviewKind::Approve | ReviewKind::Changes));
        html.push_str(&compose(c, slug, p, pin, decided));
    }
    html + "</div></div>"
}

pub(super) fn overview(c: Chrome<'_>, s: PullDetail<'_>) -> String {
    if !s.repo.features.compare || s.repo.features.large {
        return String::new();
    }
    let x = s.comparison;
    let (Some(reviews), Some(source), Some(target)) = (x.reviews, s.source_oid, s.target_oid)
    else {
        return String::new();
    };
    let Some(pin) = ReviewPin::new(
        x.versions.selected.unwrap_or(0),
        source.as_str(),
        target.as_str(),
    ) else {
        return String::new();
    };
    let can_review = s.actions.comment
        && s.publication == Publication::None
        && !x.merge_conflict
        && x.current_source == Some(source)
        && x.current_target == Some(target);
    let respond = can_review && s.pull.state == State::Open && s.pull.comment_count < 128;
    bar(
        c,
        s.repo.slug,
        s.pull,
        x.versions,
        reviews,
        pin,
        Controls {
            submit: can_review,
            respond,
            manage: respond && writable(c, s.permission),
            candidates: x.reviewers,
        },
    )
}
