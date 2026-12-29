// SPDX-License-Identifier: MIT
use rv_ui::{
    code::{Commit, Oid},
    commit::*,
    *,
};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
fn page(patch: Patch<'_>, at_tip: bool, visible: bool) -> Result<String, Denial> {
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
    let entry = Change {
        path: "src/<label> & file.rs",
        before: Some(0o100644),
        after: Some(0o100755),
    };
    let commit = Commit {
        oid: Oid::from_git(A).unwrap(),
        subject: "<test & review>",
    };
    let repo = RepoChrome {
        slug: repo,
        active: RepoTab::Code,
        features: RepoFeatures::default(),
        detail: true,
        branch: None,
    };
    render(
        c,
        Review {
            repo,
            branch: "feature/build",
            tip: Oid::from_git(if at_tip { A } else { B }).unwrap(),
            commit,
            parent: Oid::from_git("cccccccccccccccccccccccccccccccccccccccc"),
            parent_visible: false,
            other_parents: &[(Oid::from_git(B).unwrap(), Some("feature/second"))],
            description: "Details <script>\n&",
            files: &[entry],
            selected: 0,
            patch: Some(patch),
        },
    )
}

#[test]
fn diff_escapes_paths_and_links_each_file_to_its_own_revision() {
    let patch = Patch::Text {
        before: "unchanged\nbefore\n",
        after: "unchanged\n</code><script>\r\n&",
    };
    assert_eq!(page(patch, true, false), Err(Denial::UnknownRepository));
    let html = page(patch, true, true).unwrap();
    for token in [
        "&lt;test &amp; review&gt;",
        "&lt;label&gt; &amp; file.rs",
        "First parent",
        "Second parent",
        "?branch=feature%2Fsecond&amp;expected_tip=",
        "Details &lt;script&gt;\n&amp;",
        "100644 → 100755",
        "No newline at end of file",
        "@@ -1,2 +1,3 @@",
        "+&lt;/code&gt;&lt;script&gt;␍",
        "+&amp;",
    ] {
        assert!(html.contains(token), "{token}");
    }
    assert!(!html.contains("<script>") && !html.contains("/commit/cccc"));
    assert!(html.contains(&format!(
        "?branch=feature%2Fbuild&amp;path=src%2F%3Clabel%3E+%26+file.rs&amp;expected_tip={A}#L2"
    )));
    let old = page(patch, false, true).unwrap();
    assert!(old.contains("review-history") && old.contains("review-open"));
    assert!(old.contains(&format!("/r/parts/history?branch=feature%2Fbuild&amp;path=src%2F%3Clabel%3E+%26+file.rs&amp;expected_tip={B}&amp;rev={A}#L2")));
    assert!(!old.contains(&format!("expected_tip={B}#L2")));
}

#[test]
fn huge_patch_and_expensive_patch_are_visibly_limited() {
    let many = "&\n".repeat(65536);
    let html = page(
        Patch::Text {
            before: "",
            after: &many,
        },
        true,
        true,
    )
    .unwrap();
    assert!(html.len() < 1024 * 1024 && html.contains("preview limit"));
    assert_eq!(html.matches("review-row plus").count(), 1800);
    let html = page(
        Patch::Text {
            before: "",
            after: &"&".repeat(131072),
        },
        true,
        true,
    )
    .unwrap();
    assert!(html.contains("preview limit") && !html.contains("review-row plus"));
    let html = page(
        Patch::Text {
            before: &"a\nb\n".repeat(3000),
            after: &"c\nb\n".repeat(3000),
        },
        true,
        true,
    )
    .unwrap();
    assert!(html.contains("preview limit") && !html.contains("review-row plus"));
}

#[test]
fn non_text_changes_do_not_display_an_empty_comparison() {
    for (p, note) in [
        (Patch::Binary, "Binary file"),
        (Patch::Lfs, "Git LFS"),
        (Patch::ModeOnly, "Only file permissions"),
        (Patch::Limited, "preview limit"),
        (
            Patch::Text {
                before: "",
                after: "",
            },
            "Empty file",
        ),
    ] {
        let html = page(p, true, true).unwrap();
        assert!(html.contains(note));
        assert!(!html.contains("review-scroll") && !html.contains("review-wrap"));
    }
}
