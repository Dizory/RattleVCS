// SPDX-License-Identifier: MIT
use rv_ui::{
    code::{Commit, Oid},
    file_history::*,
    *,
};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccccccccccc";
const D: &str = "dddddddddddddddddddddddddddddddddddddddd";
const PATH: &str = "dir+/Ф <&>.txt";

fn page(
    content: Option<Content<'_>>,
    path: &str,
    visible: bool,
    at_tip: bool,
) -> Result<String, Denial> {
    selection(None, content, path, visible, at_tip)
}

fn selection(
    base: Option<(u32, Content<'_>)>,
    content: Option<Content<'_>>,
    path: &str,
    visible: bool,
    at_tip: bool,
) -> Result<String, Denial> {
    annotated(base, content, path, visible, at_tip, None)
}

fn annotated(
    base: Option<(u32, Content<'_>)>,
    content: Option<Content<'_>>,
    path: &str,
    visible: bool,
    at_tip: bool,
    blame: Option<Blame<'_>>,
) -> Result<String, Denial> {
    let repo = Slug::from_catalog("parts").unwrap();
    let slugs = [repo];
    let actor = Account {
        name: "reader",
        role: Role::Reader,
    };
    let csrf = Csrf::from_session("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    let c = Chrome {
        diff_layout: Default::default(),
        session: Session { actor, csrf },
        locale: Locale::En,
        visible_repos: if visible { &slugs } else { &[] },
        query: "",
        notice: None,
    };
    let repo = RepoChrome {
        slug: repo,
        active: RepoTab::Code,
        features: RepoFeatures::default(),
        detail: true,
        branch: None,
    };

    let oid = |id| Oid::from_git(id).unwrap();
    let regular = Some(0o100644);
    let change = |id, subject, before, after| Change {
        commit: Commit {
            oid: oid(id),
            subject,
        },
        before,
        after,
    };
    let changes = [
        change(A, "<b>restore</b>", None, regular),
        change(B, "delete", regular, None),
        change(C, "make executable & test", regular, Some(0o100755)),
        change(D, "", None, regular),
    ];
    render(
        c,
        History {
            repo,
            branch: "feature/work",
            tip: oid(A),
            path,
            changes: if at_tip { &changes } else { &changes[1..] },
            at_tip,
            limited: true,
            base: base.map(|(mode, content)| Snapshot {
                oid: oid(D),
                mode,
                content,
            }),
            blame,
            snapshot: content.map(|content| Snapshot {
                oid: oid(C),
                mode: 0o100755,
                content,
            }),
        },
    )
}

#[test]
fn pinned_literal_path_and_deletions() {
    assert_eq!(
        page(None, PATH, false, true),
        Err(Denial::UnknownRepository)
    );
    let html = page(None, PATH, true, true).unwrap();
    let enc = "dir%2B%2F%D0%A4+%3C%26%3E.txt";
    for token in [
        "&lt;b&gt;restore&lt;/b&gt;",
        "No commit message",
        "100644 → 100755",
        "version-current",
        "make executable &amp; test",
    ] {
        assert!(html.contains(token), "{token}");
    }
    assert!(html.contains(&format!(
        "/r/parts/history?branch=feature%2Fwork&amp;path={enc}&amp;expected_tip={A}&amp;rev={C}"
    )));
    assert!(html.contains(&format!(
        "/r/parts/commit/{B}?branch=feature%2Fwork&amp;expected_tip={A}&amp;path={enc}#patch"
    )));
    assert!(!html.contains(&format!("rev={B}")));
    assert!(!html.contains(&format!(r#"<option value="{B}""#)));
    for id in [A, C] {
        assert!(html.contains(&format!(r#"<option value="{id}" selected>{} · "#, &id[..7])));
    }
    assert!(html.contains(r#"name="path" value="dir+/Ф &lt;&amp;&gt;.txt""#));
    assert!(
        !page(None, &"~".repeat(1400), true, true)
            .unwrap()
            .contains("version-picker")
    );
    assert!(
        !page(None, PATH, true, false)
            .unwrap()
            .contains("version-current")
    );
    let long = page(None, &"Ф".repeat(900), true, true).unwrap();
    assert!(!long.contains("version-open") && !long.contains("version-current"));
}

#[test]
fn numbered_versions_skip_deleted_entries() {
    let v = page(
        Some(Content::Text("before\n</code><script>\n")),
        PATH,
        true,
        true,
    )
    .unwrap();
    assert!(v.contains("100755") && v.contains(r##"href="#L2""##));
    assert!(v.contains("&lt;/code&gt;&lt;script&gt;") && !v.contains("<script>"));
    for id in [D, A] {
        assert!(v.contains(&format!("rev={id}")));
    }
    assert!(!v.contains(&format!("rev={B}")));
    assert!(v.contains(&format!("commit/{C}?branch=")));
    assert!(v.contains(&format!("base={D}&amp;rev={C}")));
}

#[test]
fn no_text_for_binary_lfs_and_oversized_content() {
    let huge = "sensitive".repeat(16384);
    for (content, notice) in [
        (Content::Binary, "Binary file"),
        (Content::Lfs, "Git LFS"),
        (Content::Limited, "File is too large"),
        (Content::Text(&huge), "File is too large"),
    ] {
        let v = page(Some(content), PATH, true, true).unwrap();
        assert!(v.contains(notice) && !v.contains("source-lines") && !v.contains("sensitive"));
    }
}

#[test]
fn comparisons_link_to_the_exact_side_and_escape_text() {
    let comparison = |visible| {
        selection(
            Some((0o100644, Content::Text("one\r\n<script>\n"))),
            Some(Content::Text("one\nтест")),
            PATH,
            visible,
            true,
        )
    };
    assert_eq!(comparison(false), Err(Denial::UnknownRepository));
    let html = comparison(true).unwrap();
    for token in [
        "100644 → 100755",
        "-one<mark>␍</mark>",
        "-&lt;script&gt;",
        "+тест",
        "No newline at end of file",
    ] {
        assert!(html.contains(token), "{token}");
    }
    assert!(!html.contains("<script>"));
    assert!(html.contains(&format!("base={C}&amp;rev={D}")));
    for id in [D, C] {
        assert!(html.contains(&format!("expected_tip={A}&amp;rev={id}#L2")));
    }
    let html = selection(
        Some((0o100755, Content::Text("a\rb\nc\n"))),
        Some(Content::Text("a\nb\nd\n")),
        PATH,
        true,
        true,
    )
    .unwrap();
    assert!(!html.contains(&format!("rev={D}#L")));
    assert!(html.contains(&format!("rev={C}#L3")));
}

#[test]
fn comparisons_report_limits_without_partial_content() {
    let large = "changed\n".repeat(1801);
    let oversize = "sensitive".repeat(16384);
    let same = || Content::Text("same");
    for (mode, left, right, notice) in [
        (0o100755, same(), same(), "identical"),
        (0o100644, same(), same(), "Only file permissions"),
        (
            0o100644,
            Content::Text(""),
            Content::Text(&large),
            "preview limit",
        ),
        (0o100644, Content::Text(&oversize), same(), "preview limit"),
        (0o100644, Content::Limited, same(), "preview limit"),
        (0o100644, same(), Content::Lfs, "Git LFS"),
        (0o100644, Content::Binary, same(), "Binary file"),
    ] {
        let html = selection(Some((mode, left)), Some(right), PATH, true, true).unwrap();
        assert!(html.contains(notice), "{notice}");
        for absent in ["review-row", "review-counts", "review-wrap", "sensitive"] {
            assert!(!html.contains(absent), "{absent}");
        }
    }
    assert_eq!(
        selection(Some((0o100644, same())), None, PATH, true, true),
        Err(Denial::UnknownRepository)
    );
}

#[test]
fn blame_preserves_exact_source_positions_and_escapes_text() {
    let source = "<script>\r\n\r\n&&&\n\tline\u{2028}four\nlast";
    let c = Oid::from_git(C).unwrap();
    let d = Oid::from_git(D).unwrap();
    let line = |oid, line| Some(Origin { oid, line });
    let view = || {
        Some(Blame {
            start: 1,
            lines: Some(vec![line(c, 1), line(c, 2), line(d, 40), line(d, 44), None]),
        })
    };
    let page = annotated(None, Some(Content::Text(source)), PATH, true, true, view()).unwrap();
    assert!(page.contains("blame-panel") && page.contains("id=\"blame-wrap\""));
    assert!(page.contains(&format!("expected_tip={A}&amp;rev={D}#L40")));
    assert!(page.contains("make executable &amp; test") && !page.contains("<script>"));
    assert!(page.contains("&lt;script&gt;") && page.contains("&amp;&amp;&amp;"));
    assert!(page.contains("\tline\u{2028}four") && !page.contains('\r'));
    assert_eq!(page.matches("class=\"blame-row").count(), 5);
    assert_eq!(page.matches("blame-repeat").count(), 1);
    assert_eq!(page.matches("blame-origin earlier").count(), 1);
    assert!(!page.contains("class=\"blame-pages\""));
    assert!(annotated(None, Some(Content::Text(source)), PATH, false, true, view()).is_err());
    assert!(annotated(None, None, PATH, true, true, view()).is_err());
    assert!(
        annotated(
            Some((0o100644, Content::Binary)),
            Some(Content::Text(source)),
            PATH,
            true,
            true,
            view()
        )
        .is_err()
    );
}

#[test]
fn blame_pages_keep_the_pin_and_limit_the_rendered_size() {
    let source = "a\n".repeat(4096);
    let at = |start| {
        annotated(
            None,
            Some(Content::Text(&source)),
            PATH,
            true,
            true,
            Some(Blame {
                start,
                lines: Some(vec![None; 4096]),
            }),
        )
    };
    let second = at(101).unwrap();
    assert_eq!(second.matches("class=\"blame-row").count(), 100);
    assert!(second.contains("id=\"L101\"") && !second.contains("id=\"L100\""));
    assert!(second.contains(&format!("expected_tip={A}&amp;rev={C}&amp;blame=201")));
    assert!(second.contains(&format!("name=\"rev\" value=\"{C}\"")));
    assert!(second.contains("name=\"path\" value=\"dir+/Ф &lt;&amp;&gt;.txt\""));
    assert!(second.contains("name=\"blame\" type=\"number\" min=\"1\" max=\"4096\""));
    assert_eq!(at(4096).unwrap().matches("class=\"blame-row").count(), 1);
    assert!(at(0).is_err() && at(4097).is_err());
    let giant = "&".repeat(128 * 1024 - 198) + &"\na".repeat(99);
    let long_path = "d/".repeat(930) + "f";
    let full = annotated(
        None,
        Some(Content::Text(&giant)),
        &long_path,
        true,
        true,
        Some(Blame {
            start: 1,
            lines: Some(vec![
                Some(Origin {
                    oid: Oid::from_git(D).unwrap(),
                    line: 1
                });
                100
            ]),
        }),
    )
    .unwrap();
    assert!(full.len() < 1024 * 1024 && full.contains("blame-origin"));
}

#[test]
fn blame_handles_incomplete_data_without_inventing_a_commit() {
    let row = |id, line| {
        Some(vec![Some(Origin {
            oid: Oid::from_git(id).unwrap(),
            line,
        })])
    };
    for lines in [None, Some(vec![]), row(B, 1), row(D, 0), row(C, 4097)] {
        let html = annotated(
            None,
            Some(Content::Text("one")),
            PATH,
            true,
            true,
            Some(Blame { start: 1, lines }),
        )
        .unwrap();
        assert!(
            html.contains("unavailable")
                && !html.contains("blame-origin")
                && !html.contains("blame-wrap")
        );
    }
    let html = annotated(
        None,
        Some(Content::Text("one")),
        PATH,
        true,
        true,
        Some(Blame {
            start: 2,
            lines: row(C, 1),
        }),
    )
    .unwrap();
    assert!(html.contains("blame=1") && !html.contains("blame-origin"));
    for variant in [
        Content::Text(""),
        Content::Text("bare\rreturn"),
        Content::Lfs,
        Content::Binary,
        Content::Limited,
    ] {
        assert!(
            !page(Some(variant), PATH, true, true)
                .unwrap()
                .contains("class=\"blame-link\"")
        );
    }
    assert!(
        page(Some(Content::Text("x")), PATH, true, true)
            .unwrap()
            .contains(&format!("expected_tip={A}&amp;rev={C}&amp;blame=1"))
    );
}
