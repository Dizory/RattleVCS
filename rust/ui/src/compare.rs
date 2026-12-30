// SPDX-License-Identifier: MIT
//! Server-rendered branch review and optional pull request form.
use crate::{
    code::{self, Commit, Oid},
    commit, *,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Changes,
    Tips,
}
impl Mode {
    fn key(self) -> &'static str {
        match self {
            Self::Changes => "changes",
            Self::Tips => "tips",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Branch<'a> {
    pub name: &'a str,
    pub tip: Oid<'a>,
}

#[derive(Clone, Copy)]
pub enum Fork<'a> {
    Unique(Oid<'a>),
    Unrelated,
    Ambiguous,
}

#[derive(Clone, Copy)]
pub enum Pull<'a> {
    None,
    Existing(u32),
    New,
    Compose(Option<Draft<'a>>),
}

#[derive(Clone, Copy)]
pub struct Draft<'a> {
    pub source: &'a str,
    pub target: &'a str,
    pub title: &'a str,
    pub body: &'a str,
    pub draft: bool,
}

#[derive(Clone, Copy)]
pub enum MergeCheck {
    Clean,
    Conflicts(usize),
    Unsupported,
}

pub struct Review<'a> {
    pub merge: Option<MergeCheck>,
    pub pull: Pull<'a>,
    pub base: Branch<'a>,
    pub head: Branch<'a>,
    pub mode: Mode,
    pub fork: Fork<'a>,
    pub ahead: usize,
    pub behind: usize,
    pub commits: &'a [(Commit<'a>, bool)],
    pub files: Option<&'a [commit::Change<'a>]>,
    pub selected: usize,
    pub patch: Option<commit::Patch<'a>>,
}

pub enum State<'a> {
    Empty,
    Single {
        branch: Branch<'a>,
        can_push: bool,
    },
    Moved,
    Draft(Draft<'a>),
    Compared {
        branches: &'a [&'a str],
        review: Review<'a>,
    },
}

pub(super) fn pinned(slug: Slug<'_>, base: Branch<'_>, head: Branch<'_>, mode: Mode) -> String {
    format!(
        "{}/compare?base={}&head={}&mode={}&expected_base={}&expected_head={}",
        slug.url(),
        form_pct(base.name),
        form_pct(head.name),
        mode.key(),
        base.tip.as_str(),
        head.tip.as_str()
    )
}

pub(super) fn link(l: Locale, slug: Slug<'_>, branch: Option<&str>) -> String {
    let path = slug.url() + "/compare";
    let query = match branch {
        Some(name) if !name.is_empty() && name != "main" => format!("?head={}", form_pct(name)),
        _ => String::new(),
    };
    let label = l.tr("compare.link");
    format!(
        r#"<a class="btn compare-link" href="{path}{}" aria-label="{label}" title="{label}">{}<span>{label}</span></a>"#,
        escape(&query),
        icon("compare")
    )
}

fn selector(l: Locale, key: &str, branches: &[&str], picked: Branch<'_>) -> String {
    let mut out = format!(
        r#"<label class="compare-select">{}<span>{}</span><select name="{key}" dir="ltr" translate="no" aria-label="{}">"#,
        icon("branch"),
        l.tr(&format!("compare.{key}")),
        l.tr(&format!("compare.{key}"))
    );
    for branch in branches {
        let v = escape(branch);
        let selected = if *branch == picked.name {
            " selected"
        } else {
            ""
        };
        let _ = write!(out, r#"<option value="{v}"{selected}>{v}</option>"#);
    }
    out.push_str("</select></label>");
    out
}

fn controls(l: Locale, slug: Slug<'_>, branches: &[&str], s: &Review<'_>, primary: bool) -> String {
    let emphasis = if primary { " btn-primary" } else { "" };
    let swap = l.tr("compare.swap");
    let mut html = format!(
        r#"<form class="compare-form" method="get" action="{}/compare">
        {}{}{}<button class="btn compare-run{emphasis}" type="submit">{}</button>
        <button class="btn compare-swap" type="submit" name="swap" value="1" title="{swap}" aria-label="{swap}">{}</button></form>
        <div class="compare-options"><nav aria-label="{}">"#,
        slug.url(),
        selector(l, "base", branches, s.base),
        selector(l, "head", branches, s.head),
        hidden("mode", s.mode.key()),
        l.tr("compare.action"),
        icon("swap"),
        l.tr("compare.view")
    );
    for view in [Mode::Changes, Mode::Tips] {
        let current = if view == s.mode {
            r#" aria-current="page""#
        } else {
            ""
        };
        let href = escape(&pinned(slug, s.base, s.head, view));
        let _ = write!(
            html,
            r#"<a href="{href}"{current}>{}</a>"#,
            l.tr(&format!("compare.{}", view.key()))
        );
    }
    html.push_str("</nav>");
    if let Fork::Unique(id) = s.fork {
        let _ = write!(
            html,
            r#"<span class="compare-base">{} <code translate="no" title="{}">{}</code></span>"#,
            l.tr("compare.merge_base"),
            id.as_str(),
            id.short(10)
        );
    }
    html.push_str("</div>");
    html
}

fn merge_status(l: Locale, s: &Review<'_>) -> String {
    let (class, label) = match s.merge {
        Some(MergeCheck::Clean) => ("ready", l.tr("compare.merge_clean").to_owned()),
        Some(MergeCheck::Conflicts(n)) => (
            "blocked",
            format!("{} · {n}", l.tr("compare.merge_conflicts")),
        ),
        Some(MergeCheck::Unsupported) => ("limited", l.tr("compare.merge_limited").to_owned()),
        None => return String::new(),
    };
    format!(r#"<p class="compare-merge {class}">{label}</p>"#)
}

fn commits(l: Locale, slug: Slug<'_>, s: &Review<'_>) -> String {
    let mut html = format!(
        r#"<span class="compare-counts"><span>{} <bdi>{}</bdi></span><span>{} <bdi>{}</bdi></span></span>"#,
        l.tr("compare.ahead"),
        s.ahead,
        l.tr("compare.behind"),
        s.behind
    );
    if s.commits.is_empty() {
        return format!(
            r#"<div class="compare-stats">{}{html}</div>"#,
            branch_link(slug, s.head)
        );
    }
    html = format!(
        r#"<details class="compare-log"><summary>{} {} {}{html}</summary>"#,
        icon("chevron"),
        l.tr("compare.commits"),
        branch_link_text(s.head)
    );
    html.push_str(&commit_rows(l, slug, s, true));
    html.push_str("</details>");
    html
}

pub(super) fn commit_rows(l: Locale, slug: Slug<'_>, s: &Review<'_>, head_current: bool) -> String {
    let mut html = String::from("<ol>");
    for (c, linkable) in s.commits {
        let label = if c.subject.is_empty() {
            l.tr("code.no_commit_subject")
        } else {
            escape(c.subject)
        };
        let title = format!(
            r#"<bdi>{label}</bdi><code title="{}">{}</code>"#,
            c.oid.as_str(),
            c.oid.short(10)
        );
        if head_current && *linkable {
            let href = escape(&commit::url(slug, s.head.name, s.head.tip, c.oid));
            let _ = write!(html, r#"<li><a href="{href}">{title}</a></li>"#);
        } else {
            let _ = write!(html, r#"<li><span>{title}</span></li>"#);
        }
    }
    html.push_str("</ol>");
    if s.ahead > s.commits.len() {
        let _ = write!(
            html,
            r#"<p class="review-note">{}</p>"#,
            l.tr("compare.commits_limit")
        );
    }
    html
}

fn branch_link_text(branch: Branch<'_>) -> String {
    format!(
        r#"<code class="compare-name" translate="no" title="{0}">{0}</code>"#,
        escape(branch.name)
    )
}
fn branch_link(slug: Slug<'_>, branch: Branch<'_>) -> String {
    format!(
        r#"<a href="{}">{}</a>"#,
        escape(&code::repo_url(slug, branch.name, "")),
        branch_link_text(branch)
    )
}

fn note(l: Locale, key: &str) -> String {
    format!(
        r#"<div class="panel compare-note">{}<p>{}</p></div>"#,
        icon("info"),
        l.tr(key)
    )
}

fn single(l: Locale, slug: Slug<'_>, branch: Branch<'_>, can_push: bool) -> String {
    let href = escape(&commit::url(slug, branch.name, branch.tip, branch.tip));
    let mut body = format!(
        r#"<section class="panel compare-single"><header class="panel-header">{} {}<a class="review-open" href="{href}">{} {}</a></header><p>{}</p>"#,
        icon("branch"),
        branch_link(slug, branch),
        icon("commit"),
        l.tr("compare.last"),
        l.tr(if can_push {
            "compare.no_peer"
        } else {
            "compare.no_peer_reader"
        })
    );
    if can_push {
        let _ = write!(
            body,
            r#"<details><summary>{}</summary><p>{}</p>
        <pre tabindex="0"><code>git switch -c feature/review
git push -u origin feature/review</code></pre></details>"#,
            l.tr("compare.how"),
            l.tr("compare.publish")
        );
    }
    body.push_str("</section>");
    body
}

pub(super) fn changes(
    l: Locale, slug: Slug<'_>, s: &Review<'_>, pinned_url: &str, source_links: bool,
    annotations:Option<&pr::Annotations>,
    controls: commit::Controls<'_>,
) -> Result<String, Denial> {
    let Some(files) = s.files else {
        return Ok(note(
            l,
            match s.fork {
                Fork::Ambiguous => "compare.ambiguous",
                Fork::Unrelated => "compare.unrelated",
                Fork::Unique(_) => return Err(Denial::UnknownRepository),
            },
        ));
    };
    if files.is_empty() {
        let key = if s.base.name == s.head.name && s.base.tip == s.head.tip {
            "compare.same"
        } else if s.base.tip == s.head.tip {
            "compare.one_tip"
        } else if s.ahead == 0 && s.mode == Mode::Changes {
            "compare.no_diff"
        } else {
            "compare.empty"
        };
        return Ok(note(l, key));
    }
    commit::files(
        l,
        commit::Files {
            slug,
            branch: s.head.name,
            tip: s.head.tip,
            revision: s.head.tip,
            source_links,
            annotations,
            controls,
            files,
            selected: s.selected,
            patch: s.patch,
        },
        &escape(pinned_url),
    )
}

fn form(
    c: Chrome<'_>,
    slug: Slug<'_>,
    s: &Review<'_>,
    back: &str,
    draft: Option<Draft<'_>>,
) -> String {
    let l = c.locale;
    let subject = s
        .commits
        .first()
        .filter(|(commit, _)| s.ahead == 1 && commit.oid == s.head.tip)
        .map(|(commit, _)| commit.subject)
        .filter(|t| t.len() <= 240 && t.chars().count() <= 120 && !t.chars().any(char::is_control))
        .unwrap_or("");
    let branch = |key, branch: Branch<'_>| {
        format!(
            r#"<span><span>{}</span> {} <code class="compare-sha" translate="no">{}</code></span>"#,
            l.tr(key),
            branch_link_text(branch),
            branch.tip.short(8)
        )
    };
    let mut html = format!(
        r#"<form class="panel compare-new" action="{}/pulls/create" method="post">
        {}{}{}{}{}
        <div class="compare-pair">{}<span class="compare-arrow" aria-hidden="true">←</span>{}</div>"#,
        slug.url(),
        csrf(c.session.csrf),
        hidden("source", s.head.name),
        hidden("target", s.base.name),
        hidden("expected_source", s.head.tip.as_str()),
        hidden("expected_target", s.base.tip.as_str()),
        branch("compare.base", s.base),
        branch("compare.head", s.head)
    );
    let (title, body, button) = if let Some(v) = draft {
        let _ = write!(
            html,
            r#"<p class="compare-alert compare-changed" role="alert">{} {}</p>"#,
            icon("info"),
            l.tr("compare.changed")
        );
        (v.title, v.body, "compare.resubmit")
    } else {
        (subject, "", "compare.submit")
    };
    html.push_str(&merge_status(l, s));
    if s.behind > 0 && s.merge.is_none() {
        let _ = write!(
            html,
            r#"<p class="compare-alert">{} {}</p>"#,
            icon("info"),
            l.tr("compare.update")
        );
    }
    let _ = write!(
        html,
        r#"<label for="pr-title">{}</label>
        <input id="pr-title" type="text" name="title" value="{}" required maxlength="120" dir="auto" aria-describedby="pr-title-help">
        <small id="pr-title-help">{}</small>
        <label for="pr-body">{}</label>
        <textarea id="pr-body" name="body" rows="5" maxlength="1000" dir="auto" aria-describedby="pr-body-help">
{}</textarea>
        <small id="pr-body-help">{}</small>
        <label class="compare-draft-option"><input name="draft" type="checkbox" value="1"{}> {}</label>
        <div class="compare-submit"><a href="{}">{}</a>
        <button class="btn btn-primary" type="submit">{}{}</button></div></form>"#,
        l.tr("pull.title"),
        escape(title),
        l.tr("pull.title_limit"),
        l.tr("pull.description"),
        escape(body),
        l.tr("pull.body_limit"),
        if draft.is_some_and(|v| v.draft) {" checked"} else {""},
        crate::workspace::bilingual(l,"Создать черновик","Create as draft"),
        escape(back),
        l.tr("compare.back"),
        icon("pull"),
        l.tr(button)
    );
    html
}

fn recovery(l: Locale, slug: Slug<'_>, v: Draft<'_>) -> String {
    let fresh = format!(
        "{}/compare?base={}&head={}",
        slug.url(),
        form_pct(v.target),
        form_pct(v.source)
    );
    format!(
        r#"<section class="panel compare-new compare-draft">
        <p role="alert" class="compare-alert">{} {}</p>
        <label for="pr-title">{}</label>
        <input id="pr-title" type="text" value="{}" readonly dir="auto">
        <label for="pr-body">{}</label>
        <textarea id="pr-body" rows="5" readonly dir="auto">{}</textarea>
        <div class="compare-submit"><a href="{}/compare">{}</a>
        <a class="btn" href="{}">{}</a></div></section>"#,
        icon("info"),
        l.tr("compare.draft"),
        l.tr("pull.title"),
        escape(v.title),
        l.tr("pull.description"),
        escape(v.body),
        slug.url(),
        l.tr("compare.back"),
        escape(&fresh),
        l.tr("compare.review")
    )
}

pub fn render(c: Chrome<'_>, repo: RepoChrome<'_>, state: State<'_>) -> Result<String, Denial> {
    if !c.visible_repos.contains(&repo.slug) || repo.features.large {
        return Err(Denial::UnknownRepository);
    }
    let slug = repo.slug;
    let l = c.locale;
    let mut heading = "compare.heading";
    let mut return_to = slug.url() + "/compare";
    let mut meta = String::new();
    let mut body = String::new();
    match state {
        State::Draft(draft) => {
            heading = "compare.create";
            body.push_str(&recovery(l, slug, draft));
        }
        State::Moved => {
            body.push_str(&note(l, "compare.moved"));
            let _ = write!(
                body,
                r#"<a class="btn compare-refresh" href="{return_to}">{}</a>"#,
                l.tr("compare.reload")
            );
        }
        State::Empty => body.push_str(&note(l, "compare.empty_repo")),
        State::Single { branch, can_push } => body.push_str(&single(l, slug, branch, can_push)),
        State::Compared {
            branches,
            review: s,
        } => {
            if !branches.contains(&s.base.name) || !branches.contains(&s.head.name) {
                return Err(Denial::UnknownRepository);
            }
            let link = pinned(slug, s.base, s.head, s.mode);
            return_to = link.clone();
            if s.files.is_some_and(|files| !files.is_empty()) {
                let _ = write!(return_to, "&file={}", s.selected + 1);
            }
            let dots = if s.mode == Mode::Changes { "..." } else { ".." };
            let label = l.tr("compare.permalink");
            meta = format!(
                r#"<a class="compare-pin" title="{label}" aria-label="{label}" href="{}"><code>{}{dots}{}</code>{}</a>"#,
                escape(&return_to),
                s.base.tip.short(8),
                s.head.tip.short(8),
                icon("link")
            );
            let can_open = c.session.actor.role != Role::Reader
                && s.ahead > 0
                && s.base.name != s.head.name
                && s.base.tip != s.head.tip
                && matches!(s.fork, Fork::Unique(_));
            match s.pull {
                Pull::Existing(n) if n > 0 => {
                    let _ = write!(
                        meta,
                        r#"<a class="btn compare-existing" href="{}/pulls/{n}">{}{} #{n}</a>"#,
                        slug.url(),
                        icon("pull"),
                        l.tr("compare.existing")
                    );
                }
                Pull::New if can_open => {
                    let _ = write!(
                        meta,
                        r#"<a class="btn btn-primary compare-create" href="{}&amp;new=1">{}{}</a>"#,
                        escape(&return_to),
                        icon("pull"),
                        l.tr("pull.new")
                    );
                }
                Pull::Compose(draft) if can_open => {
                    if draft.is_some_and(|v| v.source != s.head.name || v.target != s.base.name) {
                        return Err(Denial::UnknownRepository);
                    }
                    heading = "compare.create";
                    body.push_str(&form(c, slug, &s, &return_to, draft));
                    return_to.push_str("&new=1");
                }
                _ => (),
            }
            if !(can_open && matches!(s.pull, Pull::Compose(_))) {
                let primary = !can_open || !matches!(s.pull, Pull::New);
                body.push_str(&controls(l, slug, branches, &s, primary));
                body.push_str(&merge_status(l, &s));
            }
            body.push_str(&commits(l, slug, &s));
            body.push_str(&changes(l, slug, &s, &link, true, None, commit::Controls::new(c, &return_to))?);
        }
    }
    let body = format!(
        r#"<div class="branch-compare"><header class="compare-heading"><h1>{}</h1>{meta}</header>{body}</div>"#,
        l.tr(heading)
    );
    Ok(document(
        l,
        l.text(heading),
        &shell_at(
            c,
            Active::Repos,
            Some(RepoChrome {
                active: RepoTab::Pulls,
                detail: true,
                ..repo
            }),
            &body,
            Some(&return_to),
        ),
    ))
}
