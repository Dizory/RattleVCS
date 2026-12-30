// SPDX-License-Identifier: MIT
use rv_ui::{
    code::{Commit, Oid},
    commit::{Change, Patch},
    compare::{self, Branch, Fork, Mode, Review, State},
    *,
};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccccccccccc";

fn page(state: State<'_>, visible: bool, large: bool, locale: Locale) -> Result<String, Denial> {
    as_role(state, visible, large, locale, Role::Reader)
}

fn as_role(
    state: State<'_>,
    visible: bool,
    large: bool,
    locale: Locale,
    role: Role,
) -> Result<String, Denial> {
    let slug = Slug::from_catalog("sample").unwrap();
    let slugs = [slug];
    let actor = Account {
        name: "fixture",
        role,
    };
    let csrf = Csrf::from_session("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    let chrome = Chrome {
        diff_layout: Default::default(),
        session: Session { actor, csrf },
        locale,
        visible_repos: if visible { &slugs } else { &[] },
        query: "",
        notice: None,
    };
    let repo = RepoChrome {
        slug,
        active: RepoTab::Pulls,
        detail: true,
        branch: None,
        features: RepoFeatures {
            compare: true,
            large,
            ..Default::default()
        },
    };
    compare::render(chrome, repo, state)
}

fn branch(name: &'static str, tip: &'static str) -> Branch<'static> {
    Branch {
        name,
        tip: Oid::from_git(tip).unwrap(),
    }
}

#[test]
fn create_is_bound_to_a_visible_pair_and_an_explicit_permission() {
    use compare::Pull;
    let commits = [(
        Commit {
            oid: Oid::from_git(B).unwrap(),
            subject: "Improve <code> & output",
        },
        true,
    )];
    let roles = |role, pull, ahead| {
        as_role(
            State::Compared {
                branches: &["main", "work/one"],
                review: Review {
                    pull,
                    base: branch("main", A),
                    head: branch("work/one", B),
                    mode: Mode::Changes,
                    fork: Fork::Unique(Oid::from_git(A).unwrap()),
                    ahead,
                    behind: 0,
                    merge: None,
                    commits: &commits,
                    files: Some(&[]),
                    selected: 0,
                    patch: None,
                },
            },
            true,
            false,
            Locale::En,
            role,
        )
    };
    for (role, permission, ahead) in [
        (Role::Reader, Pull::Compose(None), 1),
        (Role::Writer, Pull::None, 1),
        (Role::Owner, Pull::Compose(None), 0),
    ] {
        let body = roles(role, permission, ahead).unwrap();
        assert!(!body.contains("/pulls/create") && !body.contains("compare-create"));
    }
    let existing = roles(Role::Reader, Pull::Existing(12), 1).unwrap();
    assert!(existing.contains("href=\"/r/sample/pulls/12\""));
    assert!(roles(Role::Writer, Pull::New, 1)
        .unwrap()
        .contains("&amp;new=1"));
    let html = roles(Role::Writer, Pull::Compose(None), 1).unwrap();
    assert!(html.contains("action=\"/r/sample/pulls/create\" method=\"post\""));
    assert!(html.contains("value=\"Improve &lt;code&gt; &amp; output\""));
    for (key, value) in [
        ("source", "work/one"),
        ("target", "main"),
        ("expected_source", B),
        ("expected_target", A),
    ] {
        assert!(html.contains(&format!("name=\"{key}\" value=\"{value}\"")));
    }
    let draft = compare::Draft {
        source: "work/one",
        target: "main",
        title: "My draft",
        body: "</textarea> & text",
        draft: true,
    };
    let html = roles(Role::Writer, Pull::Compose(Some(draft)), 1).unwrap();
    assert!(html.contains("role=\"alert\"") && html.contains("&lt;/textarea&gt; &amp; text"));
    assert!(html.contains("name=\"draft\" type=\"checkbox\" value=\"1\" checked"));
    assert!(!html.contains("</textarea> & text") && !html.contains("/pulls/merge"));
    assert!(roles(
        Role::Writer,
        Pull::Compose(Some(compare::Draft {
            source: "other",
            ..draft
        })),
        1
    )
    .is_err());
}

#[test]
fn branch_review_escapes_text_and_pins_both_sides_of_every_patch() {
    let commits = [
        (
            Commit {
                oid: Oid::from_git(B).unwrap(),
                subject: "<review> & verify",
            },
            true,
        ),
        (
            Commit {
                oid: Oid::from_git(C).unwrap(),
                subject: "second parent",
            },
            false,
        ),
    ];
    let files = [
        Change {
            path: "old.txt",
            before: Some(0o100644),
            after: None,
        },
        Change {
            path: "dir/<part> & sample.rs",
            before: None,
            after: Some(0o100644),
        },
    ];
    let render = |mode| State::Compared {
        branches: &["main", "work/one"],
        review: Review {
            pull: compare::Pull::New,
            base: branch("main", A),
            head: branch("work/one", B),
            mode,
            fork: Fork::Unique(Oid::from_git(C).unwrap()),
            ahead: 2,
            behind: 1,
            merge: Some(compare::MergeCheck::Clean),
            commits: &commits,
            files: Some(&files),
            selected: 1,
            patch: Some(Patch::Text {
                before: "",
                after: "<script>\n",
            }),
        },
    };
    assert_eq!(
        page(render(Mode::Changes), false, false, Locale::En),
        Err(Denial::UnknownRepository)
    );
    assert_eq!(
        page(render(Mode::Tips), true, true, Locale::En),
        Err(Denial::UnknownRepository)
    );
    let html = page(render(Mode::Changes), true, false, Locale::En).unwrap();
    assert!(html.contains("&lt;review&gt; &amp; verify"));
    assert!(html.contains("compare-merge ready"));
    assert!(html.contains("dir/&lt;part&gt; &amp; sample.rs"));
    assert!(html.contains("+&lt;script&gt;") && !html.contains("<script>"));
    assert!(html.contains(&format!(
        "/commit/{B}?branch=work%2Fone&amp;expected_tip={B}"
    )));
    assert!(!html.contains(&format!("/commit/{C}")));
    let url = format!(
        "/r/sample/compare?base=main&amp;head=work%2Fone&amp;mode=changes&amp;expected_base={A}&amp;expected_head={B}"
    );
    assert!(html.contains(&format!("href=\"{url}&amp;file=1#patch\"")));
    assert!(html.contains(&format!(
        "href=\"{url}&amp;file=2#patch\" aria-current=\"page\""
    )));
    assert!(html.contains(&format!("name=\"return_to\" value=\"{url}&amp;file=2\"")));
    assert!(!html.contains("/pulls/merge") && !html.contains("/pulls/create"));
    let tips = page(render(Mode::Tips), true, false, Locale::Ru).unwrap();
    assert!(tips.contains("Сравнение веток") && tips.contains("Последние версии"));
    assert!(tips.contains("mode=tips&amp;expected_base="));
}

#[test]
fn comparison_guidance_matches_repository_state_and_access() {
    for can_push in [false, true] {
        let html = page(
            State::Single {
                branch: branch("main", A),
                can_push,
            },
            true,
            false,
            Locale::En,
        )
        .unwrap();
        assert_eq!(html.contains("git push -u"), can_push);
        assert!(html.contains("View latest commit") && html.contains(&format!("expected_tip={A}")));
    }
    let empty = page(State::Empty, true, false, Locale::Ru).unwrap();
    assert!(empty.contains("первый коммит") && !empty.contains("compare-form"));
    let stale = page(State::Moved, true, false, Locale::Ru).unwrap();
    assert!(stale.contains("Обновить сравнение") && !stale.contains("review-row"));
}
