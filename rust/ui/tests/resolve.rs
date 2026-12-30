// SPDX-License-Identifier: MIT
use rv_ui::{
    code::Oid,
    pr::{resolve::*, Pull, State},
    *,
};

const SOURCE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TARGET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ANCESTOR: &str = "cccccccccccccccccccccccccccccccccccccccc";
const TREE: &str = "dddddddddddddddddddddddddddddddddddddddd";

fn page(
    locale: Locale,
    stage: Stage<'_>,
    choices: &[Choice<'_>],
    visible: bool,
) -> Result<String, Denial> {
    page_with_plan(locale, stage, choices, visible, true, None)
}

fn page_with_plan(
    locale: Locale,
    stage: Stage<'_>,
    choices: &[Choice<'_>],
    visible: bool,
    with_plan: bool,
    revision: Option<u32>,
) -> Result<String, Denial> {
    let slug = Slug::from_catalog("sample").unwrap();
    let slugs = [slug];
    let actor = Account {
        name: "fixture",
        role: Role::Writer,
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
        features: RepoFeatures::default(),
    };
    let pull = Pull {
        id: 17.try_into().unwrap(),
        title: "Handle <source> & target",
        author: "fixture",
        created: 0,
        body: "",
        source: "work/&alpha",
        target: "main",
        state: State::Open,
        draft: false,
        comment_count: 0,
        reviews: None,
    };
    let files = [
        File {
            path: "src/long-name-for-mobile-constrained-testing-with-no-ordinary-breaks.html",
            chunks: &[
                Chunk::Common("before & after\n"),
                Chunk::Conflict {
                    source: "source <unsafe>\n",
                    target: "target &\n",
                },
                Chunk::Common("automatically merged\n"),
                Chunk::Conflict {
                    source: "",
                    target: "present\n",
                },
            ],
        },
        File {
            path: "notes/<today>.md",
            chunks: &[Chunk::Conflict {
                source: "old\n",
                target: "new\n",
            }],
        },
    ];
    render(
        chrome,
        repo,
        pull,
        Editor {
            revision,
            source: Oid::from_git(SOURCE).unwrap(),
            target: Oid::from_git(TARGET).unwrap(),
            ancestor: Oid::from_git(ANCESTOR).unwrap(),
            files: if with_plan { &files } else { &[] },
            choices,
            stage,
        },
    )
}

const CHOICES: [Choice<'_>; 3] = [
    Choice {
        mode: "manual",
        text: "\n<script>\nfirst line retained\n",
    },
    Choice {
        mode: "manual",
        text: "",
    },
    Choice {
        mode: "both",
        text: "",
    },
];

#[test]
fn editor_keeps_its_review_version_through_confirmation() {
    let html = page_with_plan(Locale::En, Stage::Edit, &[], true, true, Some(2)).unwrap();
    assert!(html.contains(r#"name="revision" value="2""#));
    assert!(html.contains(r#"href="/r/sample/pulls/17/revisions/2""#));
    assert!(html.contains(r#"name="return_to" value="/r/sample/pulls/17/revisions/2/conflicts""#));

    let stale = page_with_plan(Locale::Ru, Stage::Stale, &[], true, false, Some(2)).unwrap();
    assert!(stale.contains("Версия 2"));
    assert!(stale.contains(r#"href="/r/sample/pulls/17""#));
    assert!(!stale.contains(r#"name="revision""#));
}

#[test]
fn edit_renders_required_controls_and_escaped_context() {
    let html = page(Locale::Ru, Stage::Edit, &[], true).unwrap();
    assert!(html.contains("Разрешение конфликтов"));
    assert!(html.contains(r#"action="/r/sample/pulls/resolve" method="post""#));
    assert!(html
        .contains(r#"name="expected_ancestor" value="cccccccccccccccccccccccccccccccccccccccc""#));
    assert_eq!(html.matches("name=\"choice_1\"").count(), 4);
    assert_eq!(html.matches("name=\"choice_2\"").count(), 4);
    assert_eq!(html.matches("name=\"choice_3\"").count(), 4);
    assert_eq!(html.matches("class=\"resolve-done\"").count(), 2);
    assert!(html.contains(r#"name="done_2" value="1" required"#));
    assert!(html.contains(r#"value="preview" class="btn btn-primary""#));
    assert!(!html.contains(r#"name="expected_tree""#));
    assert!(html.contains("automatically merged"));
    assert!(html.contains("source &lt;unsafe&gt;"));
    assert!(html.contains("notes/&lt;today&gt;.md"));
    assert!(!html.contains("<unsafe>"));
}

#[test]
fn preview_submits_the_exact_choices_and_pinned_tree() {
    let results = [
        "before\nfinal & escaped\nautomatically merged\n".to_string(),
        String::new(),
    ];
    let html = page(
        Locale::En,
        Stage::Preview {
            tree: Oid::from_git(TREE).unwrap(),
            results: &results,
        },
        &CHOICES,
        true,
    )
    .unwrap();
    assert!(html.contains("Review conflict resolutions"));
    assert!(html.contains("The pull request stays open for a separate merge."));
    assert!(html.contains("final &amp; escaped\nautomatically merged"));
    assert!(html.contains("Empty file"));
    assert!(
        html.contains(r#"name="expected_tree" value="dddddddddddddddddddddddddddddddddddddddd""#)
    );
    assert!(html.contains("name=\"text_1\" value=\"\n&lt;script&gt;\nfirst line retained\n\""));
    assert!(html.contains(r#"name="text_2" value="""#));
    assert!(html.contains(r#"name="done_2" value="1""#));
    assert!(html.contains(r#"value="edit""#));
    assert!(html.contains(r#"value="commit""#));
    assert!(!html.contains("source &lt;unsafe&gt;"));
    assert!(!html.contains("<script>"));
}

#[test]
fn invalid_and_stale_views_preserve_user_text_without_offering_commit() {
    let invalid = page(
        Locale::En,
        Stage::Invalid(Problem::Block(1)),
        &CHOICES,
        true,
    )
    .unwrap();
    assert!(invalid.contains(r##"href="#resolve-conflict-1""##));
    assert_eq!(invalid.matches(r#"aria-invalid="true""#).count(), 1);
    let size = page(
        Locale::Ru,
        Stage::Invalid(Problem::Size(8292)),
        &CHOICES,
        true,
    )
    .unwrap();
    assert!(size.contains("8292 байт") && size.contains("8192 байт"));
    assert!(invalid.contains(r#"role="alert""#));
    assert!(invalid.contains(r#"value="manual" required checked"#));
    assert!(invalid.contains(">\n\n&lt;script&gt;\nfirst line retained\n</textarea>"));
    assert!(!invalid.contains(r#"value="commit""#));
    let stale = page(Locale::En, Stage::Stale, &CHOICES, true).unwrap();
    assert!(stale.contains(r#"data-stage="stale""#));
    assert!(stale.contains("first line retained"));
    assert!(stale.contains("source &lt;unsafe&gt;"));
    assert!(stale.contains("target &amp;"));
    assert!(!stale.contains("<script>"));
    assert!(!stale.contains("pr-resolve-form"));
    assert!(!stale.contains(r#"name="expected_source""#));
    assert_eq!(
        page(Locale::En, Stage::Edit, &[], false),
        Err(Denial::UnknownRepository)
    );
}

#[test]
fn stale_view_recovers_numbered_manual_edits_without_the_plan() {
    let html = page_with_plan(Locale::En, Stage::Stale, &CHOICES, true, false, None).unwrap();
    assert!(html.contains("<h3>Conflict 1</h3>"));
    assert!(html.contains("<h3>Conflict 2</h3>"));
    assert!(!html.contains("<h3>Conflict 3</h3>"));
    assert!(html.contains("\n&lt;script&gt;\nfirst line retained\n"));
    assert!(html.contains("No lines"));
    assert!(!html.contains("pr-resolve-form"));
}
