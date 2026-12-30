// SPDX-License-Identifier: MIT
use rv_ui::{
    members::{AccessForms, AccountForms, PAGE_SIZE},
    *,
};

const FORM: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const ROLE: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

fn chrome<'a>(locale: Locale, repos: &'a [Slug<'a>], role: Role) -> Chrome<'a> {
    Chrome {
        locale,
        diff_layout: Default::default(),
        visible_repos: repos,
        query: "",
        notice: None,
        session: Session {
            actor: Account {
                name: "owner",
                role,
            },
            csrf: Csrf::from_session("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        },
    }
}

#[test]
fn catalogue_shows_five_personal_requests_and_the_full_queue_link() {
    let slugs = [Slug::from_catalog("project").unwrap()];
    let other = Slug::from_catalog("other").unwrap();
    let facts = pr::ReviewFacts {
        version: Some(3),
        pending: ["owner".into()].into(),
        ..Default::default()
    };
    let mut pulls: Vec<_> = (1_u64..=10)
        .map(|id| pr::Pull {
            id: id.try_into().unwrap(),
            title: "<inspection>",
            body: "private-body",
            source: "work",
            target: "main",
            author: "anne",
            created: 0,
            state: pr::State::Open,
            draft: false,
            comment_count: 1,
            reviews: Some(&facts),
        })
        .collect();
    pulls[0].state = pr::State::Merged;
    pulls[1].state = pr::State::Closed;
    pulls[2].author = "owner";
    pulls[3].reviews = None;

    for (locale, label) in [
        (Locale::Ru, "Ждут моего отзыва"),
        (Locale::En, "Awaiting my review"),
    ] {
        let c = chrome(locale, &slugs, Role::Reader);
        let render = |c, slug| repositories_with_reviews(c, &slugs, false, Some((slug, &pulls)));
        assert_eq!(render(c, other), Err(Denial::UnknownRepository));
        let page = render(c, slugs[0]).unwrap();
        assert!(page.contains(label));
        assert!(page.contains(r#"<span class="count">6</span>"#));
        assert!(page.contains(r#"href="/r/project/pulls?q=review-requested%3A%40me""#));
        assert_eq!(page.matches("&lt;inspection&gt;").count(), 5);
        assert!(page.contains(r#"href="/r/project/pulls/5/revisions/3""#));
        assert!(!page.contains("/pulls/10/") && !page.contains("private-body"));
        assert!(
            !render(
                Chrome {
                    query: "project",
                    ..c
                },
                slugs[0]
            )
            .unwrap()
            .contains(label)
        );
        let mut stranger = c;
        stranger.session.actor.name = "luca";
        assert_eq!(
            render(stranger, slugs[0]).unwrap(),
            repositories(stranger, &slugs, false).unwrap()
        );
    }
}

fn repo(slug: Slug<'_>) -> RepoChrome<'_> {
    RepoChrome {
        slug,
        active: RepoTab::Settings,
        features: RepoFeatures {
            admin: true,
            discussions: true,
            search: true,
            ..Default::default()
        },
        detail: false,
        branch: None,
    }
}

#[test]
fn live_settings_require_the_owner_and_a_visible_repository() {
    let slugs = [Slug::from_catalog("project").unwrap()];
    let repo = repo(slugs[0]);
    let forms = Some(AccountForms {
        repo: slugs[0],
        create: FORM,
        role: ROLE,
        page: 1,
    });
    let acl = Some(AccessForms {
        nonce: FORM,
        page: 1,
    });
    for role in [Role::Reader, Role::Writer] {
        let c = chrome(Locale::En, &slugs, role);
        assert_eq!(members::accounts(c, &[], forms), Err(Denial::NotOwner));
        assert_eq!(
            members::repository_access(c, repo, &[], &[], acl),
            Err(Denial::NotOwner)
        );
    }
    let c = chrome(Locale::En, &[], Role::Owner);
    assert_eq!(
        members::accounts(c, &[], forms),
        Err(Denial::UnknownRepository)
    );
    assert_eq!(
        members::repository_access(c, repo, &[], &[], acl),
        Err(Denial::UnknownRepository)
    );
    let c = chrome(Locale::En, &slugs, Role::Owner);
    let managed = members::accounts(c, &[c.session.actor], forms).unwrap();
    assert!(managed.contains(r#"href="/r/project/settings""#));
    assert!(!managed.contains("/roles") && !managed.contains(ROLE));
    assert_eq!(managed.matches(FORM).count(), 1);
    let page = members::repository_access(c, repo, &[c.session.actor], &[], acl).unwrap();
    assert!(!page.contains(FORM));
    assert!(page.contains(r#"href="/settings""#));
}

#[test]
fn a_full_roster_stays_below_the_native_page_limit_with_all_candidates() {
    let name = "a".repeat(63);
    let slugs = [Slug::from_catalog(&name).unwrap()];
    let repo = repo(slugs[0]);
    let names: Vec<_> = (1..=511).map(|id| format!("u{id:031}")).collect();
    let mut users: Vec<_> = names
        .iter()
        .map(|name| Account {
            name,
            role: Role::Reader,
        })
        .collect();
    let grants: Vec<_> = users
        .iter()
        .map(|&user| RepositoryGrant {
            user,
            grant: Grant::Contributor,
        })
        .collect();
    users.push(Account {
        name: "owner",
        role: Role::Owner,
    });
    for locale in [Locale::Ru, Locale::En] {
        let c = chrome(locale, &slugs, Role::Owner);
        let last = users.len().div_ceil(PAGE_SIZE);
        for page in [1, 2, last] {
            let forms = Some(AccountForms {
                repo: slugs[0],
                create: FORM,
                role: ROLE,
                page,
            });
            let body = members::accounts(c, &users, forms).unwrap();
            let acl = members::repository_access(
                c,
                repo,
                &users,
                &grants,
                Some(AccessForms { nonce: FORM, page }),
            )
            .unwrap();
            let count = (grants.len() - (page - 1) * PAGE_SIZE).min(PAGE_SIZE);
            assert_eq!(body.matches(r#"action="/roles""#).count(), count);
            assert_eq!(body.matches(ROLE).count(), count);
            assert_eq!(body.matches(FORM).count(), 1);
            assert_eq!(acl.matches(FORM).count(), count + 1);
            assert_eq!(
                acl.matches(&format!(r#"action="/r/{name}/settings/set""#))
                    .count(),
                count + 1
            );
            assert_eq!(acl.matches(r#"class="member-confirm""#).count(), count);
            assert!(acl.contains(&format!(r#"<option value="{}">"#, names[510])));
            assert!(!acl.contains(r#"action="/access""#));
            assert!(!acl.contains(r#"name="slug""#));
            assert!(!acl.contains(r#"value="owner""#));
            assert_eq!(body.contains(&names[0]), page == 1);
            assert!(body.contains(&names[(page - 1) * PAGE_SIZE]));
            for html in [&body, &acl] {
                assert!(
                    html.len() < 118 * 1024,
                    "{} bytes before the server release footer",
                    html.len()
                );
                assert_eq!(html.contains(r#"rel="prev""#), page > 1);
                assert_eq!(html.contains(r#"rel="next""#), page < last);
                assert!(html.matches(r#"name="csrf""#).count() >= count);
            }
        }
    }
}
