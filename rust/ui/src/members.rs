// SPDX-License-Identifier: MIT
//! Account management and the separate grant for one repository. Live forms
//! carry a one-use receipt for the roster shown to the signed-in owner.
use super::*;

// Keep room for the full account picker even with 512 long handles.
pub const PAGE_SIZE: usize = 20;

#[derive(Clone, Copy)]
pub struct AccountForms<'a> {
    pub repo: Slug<'a>,
    pub create: &'a str,
    pub role: &'a str,
    pub page: usize,
}

#[derive(Clone, Copy)]
pub struct AccessForms<'a> {
    pub nonce: &'a str,
    pub page: usize,
}

fn address(base: &str, page: usize) -> String {
    if page <= 1 {
        base.to_owned()
    } else {
        format!("{base}?page={page}")
    }
}

fn pager(l: Locale, path: &str, total: usize, page: usize) -> String {
    let count = total.div_ceil(PAGE_SIZE);
    if count <= 1 {
        return String::new();
    }
    let mut html = String::from(r#"<nav class="members-pager">"#);
    if page > 1 {
        let _ = write!(
            html,
            r#"<a rel="prev" class="btn" href="{}">{}</a>"#,
            address(path, page - 1),
            l.tr("wb.filter.previous")
        );
    }
    let _ = write!(html, "<span>{page} / {count}</span>");
    if page < count {
        let _ = write!(
            html,
            r#"<a rel="next" class="btn" href="{}">{}</a>"#,
            address(path, page + 1),
            l.tr("wb.filter.next")
        );
    }
    html + "</nav>"
}

fn segment<T>(all: &[T], page: Option<usize>) -> &[T] {
    match page {
        None => all,
        Some(p) => {
            let from = p.saturating_sub(1).saturating_mul(PAGE_SIZE).min(all.len());
            &all[from..(from + PAGE_SIZE).min(all.len())]
        }
    }
}

fn fields(c: Chrome<'_>, ticket: Option<&str>) -> String {
    let mut out = csrf(c.session.csrf);
    if let Some(value) = ticket {
        out.push_str(&hidden("nonce", value));
    }
    out
}

fn role_options(l: Locale, selected: Role) -> String {
    [Role::Reader, Role::Writer]
        .iter()
        .map(|r| {
            fill(
                ROLE_OPTIONS_0,
                &[
                    r.code(),
                    if *r == selected { " selected" } else { "" },
                    &r.label(l),
                ],
            )
        })
        .collect()
}

pub fn accounts(
    c: Chrome<'_>,
    users: &[Account<'_>],
    forms: Option<AccountForms<'_>>,
) -> Result<String, Denial> {
    if c.session.actor.role != Role::Owner {
        return Err(Denial::NotOwner);
    }
    if forms.is_some_and(|m| !c.visible_repos.contains(&m.repo)) {
        return Err(Denial::UnknownRepository);
    }
    let l = c.locale;
    let mut rows = String::new();
    let role = fields(c, forms.map(|m| m.role));
    let create = fields(c, forms.map(|m| m.create));
    for &a in segment(users, forms.map(|m| m.page)) {
        let name = escape(a.name);
        let control = if a.role == Role::Owner {
            fill(SETTINGS_1, &[&a.role.label(l)])
        } else {
            fill(
                SETTINGS_0,
                &[
                    &role,
                    &name,
                    &l.named("owner.accounts.role_named", "{username}", a.name),
                    &role_options(l, a.role),
                    &l.named("owner.accounts.save_role_named", "{username}", a.name),
                    &l.tr("owner.accounts.save"),
                ],
            )
        };
        rows.push_str(&fill(SETTINGS_2, &[&name, &control]));
    }
    let mut listing = if rows.is_empty() {
        empty(
            l,
            "users",
            "owner.accounts.empty",
            "owner.accounts.empty_hint",
        )
    } else {
        list("member-list", &rows)
    };
    let mut lede = l.tr("owner.accounts.lede");
    let mut rules = l.tr("owner.accounts.rules");
    if let Some(live) = forms {
        let _ = write!(
            lede,
            r#" <a class="member-jump" href="{}/settings">{} {}</a>"#,
            live.repo.url(),
            l.tr("owner.access.title"),
            live.repo.as_str()
        );
        if users.len() > 8 {
            let _ = write!(
                lede,
                r##" <a class="member-jump" href="#invite-title">{}</a>"##,
                l.tr("owner.accounts.new")
            );
        }
        listing.push_str(&pager(l, "/settings", users.len(), live.page));
        if users.iter().any(|a| a.role != Role::Owner) {
            let _ = write!(
                listing,
                r#"<p class="panel-note role-effects" id="role-effects">{}</p>"#,
                l.tr("owner.accounts.effect")
            );
        }
        let _ = write!(rules, " {}", l.tr("owner.accounts.password_rule"));
    }
    let body = fill(
        SETTINGS_3,
        &[
            &l.tr("nav.access"),
            &lede,
            &l.tr("owner.accounts.users"),
            &users.len().to_string(),
            &listing,
            &l.tr("owner.accounts.new"),
            &rules,
            &l.tr("owner.accounts.each_repo"),
            &create,
            &l.tr("login.username"),
            &l.tr("owner.accounts.username_rule"),
            &l.tr("login.password"),
            &l.tr("owner.accounts.role"),
            &role_options(l, Role::Reader),
            &icon("plus"),
            &l.tr("owner.accounts.add"),
        ],
    );
    let (body, target) = if let Some(live) = forms {
        (
            format!(r#"<div class="members-page">{body}</div>"#),
            Some(address("/settings", live.page)),
        )
    } else {
        (body, None)
    };
    Ok(document(
        l,
        l.text("nav.access"),
        &shell_at(c, Active::Settings, None, &body, target.as_deref()),
    ))
}

pub fn repository_access(
    c: Chrome<'_>,
    repo: RepoChrome<'_>,
    users: &[Account<'_>],
    grants: &[RepositoryGrant<'_>],
    forms: Option<AccessForms<'_>>,
) -> Result<String, Denial> {
    if c.session.actor.role != Role::Owner || !repo.features.admin {
        return Err(Denial::NotOwner);
    }
    if !c.visible_repos.contains(&repo.slug) {
        return Err(Denial::UnknownRepository);
    }
    let l = c.locale;
    let base = repo.slug.url() + "/settings";
    let action = if forms.is_some() {
        format!("{base}/set")
    } else {
        "/access".to_owned()
    };
    let mut common = fields(c, forms.map(|m| m.nonce));
    if forms.is_none() {
        common.push_str(&hidden("slug", repo.slug.0))
    }
    let grants: Vec<_> = grants
        .iter()
        .filter(|r| r.user.role != Role::Owner)
        .collect();
    let count = grants.len();
    let mut rows = String::new();
    for (index, r) in segment(&grants, forms.map(|m| m.page)).iter().enumerate() {
        let mut label = l.tr(r.grant.key());
        if r.grant == Grant::Contributor && r.user.role == Role::Reader {
            label.push_str(&format!(" ({})", l.tr("owner.access.read_only")))
        }
        let name = escape(r.user.name);
        if forms.is_some() {
            let id = format!("revoke-{index}");
            let _ = write!(
                rows,
                r#"<li>
                <div class="record"><span class="member-name">{name}</span><span class="record-meta">{label}</span></div>
                <button type="button" class="button button-neutral member-revoke" aria-label="{}" popovertarget="{id}">{}</button>
                <div id="{id}" class="member-confirm" popover="auto" role="dialog" aria-labelledby="{id}-title" aria-describedby="{id}-info">
                  <h2 id="{id}-title">{}</h2><p id="{id}-info">{}</p>
                  <form action="{action}" method="post">{common}{}{}
                    <button class="btn" type="button" popovertarget="{id}" popovertargetaction="hide" autofocus>{}</button>
                    <button class="btn member-revoke" type="submit">{}</button>
                  </form>
                </div></li>"#,
                l.named("owner.access.revoke_named", "{username}", r.user.name),
                l.tr("owner.access.revoke"),
                l.named("owner.access.confirm", "{username}", r.user.name),
                l.tr("owner.access.confirm_effect"),
                hidden("username", r.user.name),
                hidden("level", "none"),
                l.tr("pull.verdict_cancel"),
                l.tr("owner.access.revoke")
            );
            continue;
        }
        rows.push_str(&fill(
            REPO_ACCESS_0,
            &[
                &name,
                &label,
                &action,
                &common,
                &name,
                &l.named("owner.access.revoke_named", "{username}", r.user.name),
                &l.tr("owner.access.revoke"),
            ],
        ));
    }
    let mut listing = if count == 0 {
        empty(l, "users", "owner.access.empty", "owner.access.empty_hint")
    } else {
        list("member-list", &rows)
    };
    if let Some(live) = forms {
        listing.push_str(&pager(l, &base, count, live.page));
    }
    let mut names = String::new();
    for u in users.iter().filter(|u| u.role != Role::Owner) {
        let n = escape(u.name);
        names.push_str(&fill(REPO_ACCESS_1, &[&n, &n, &u.role.label(l)]));
    }
    let controls = if names.is_empty() {
        fill(
            REPO_ACCESS_3,
            &[
                &l.tr("owner.access.start"),
                &l.tr("owner.access.add_user"),
                &l.tr("owner.access.in_forge"),
            ],
        )
    } else {
        fill(
            REPO_ACCESS_2,
            &[
                &action,
                &common,
                &l.tr("owner.access.user"),
                &l.tr("owner.access.choose_user"),
                &names,
                &l.tr("owner.access.level"),
                &l.tr("owner.access.viewer"),
                &l.tr("owner.access.contributor"),
                &l.tr("owner.access.save"),
            ],
        )
    };
    let panel = fill(
        REPO_ACCESS_4,
        &[
            &l.tr("owner.access.title"),
            &count.to_string(),
            &l.tr("owner.access.rules"),
            &l.tr("owner.access.effects"),
            &listing,
            &controls,
        ],
    );
    let title = l.tr("repo.settings_title");
    let mut lede = l.tr("owner.repo.lede");
    if forms.is_some() && !names.is_empty() {
        let _ = write!(
            lede,
            r#" <a class="member-jump" href="/settings">{}</a>"#,
            l.tr("owner.accounts.users")
        );
    }
    let body = format!(
        r#"<header class="page-heading repo-page-heading settings"><div class="repo-heading-row"><h1 dir="auto">{title}</h1></div><p class="lede">{lede}</p></header>{panel}"#
    );
    let (body, target) = if let Some(live) = forms {
        (
            format!(r#"<div class="members-page">{body}</div>"#),
            Some(address(&base, live.page)),
        )
    } else {
        (body, None)
    };
    Ok(document(
        l,
        l.text("repo.settings_title"),
        &shell_at(
            c,
            Active::Repos,
            Some(RepoChrome {
                active: RepoTab::Settings,
                ..repo
            }),
            &body,
            target.as_deref(),
        ),
    ))
}
