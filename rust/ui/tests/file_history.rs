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
    let repo = Slug::from_catalog("parts").unwrap();
    let slugs = [repo];
    let actor = Account {
        name: "reader",
        role: Role::Reader,
    };
    let csrf = Csrf::from_session("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    let c = Chrome {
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
    assert!(!page(None, PATH, true, false)
        .unwrap()
        .contains("version-current"));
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
