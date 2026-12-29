// SPDX-License-Identifier: MIT
use rv_ui::{
    Account, Chrome, Csrf, Denial, Locale, RepoChrome, RepoFeatures, RepoTab, Role, Session, Slug,
    code::Oid,
    escape,
    search::{Hit, Results, Search, render},
};

const CSRF: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const TIP: &str = "1234567890123456789012345678901234567890";

fn slug(name: &str) -> Slug<'_> {
    Slug::from_catalog(name).unwrap()
}

fn chrome<'a>(locale: Locale, repos: &'a [Slug<'a>]) -> Chrome<'a> {
    Chrome {
        diff_layout: Default::default(),
        locale,
        session: Session {
            actor: Account {
                name: "Viewer",
                role: Role::Reader,
            },
            csrf: Csrf::from_session(CSRF).unwrap(),
        },
        visible_repos: repos,
        query: "",
        notice: None,
    }
}

fn search(repo: Slug<'_>) -> Search<'_> {
    Search {
        repo: RepoChrome {
            slug: repo,
            active: RepoTab::Code,
            features: RepoFeatures {
                search: true,
                ..RepoFeatures::default()
            },
            detail: false,
            branch: None,
        },
        branches: &["main"],
        branch: "main",
        tip: Oid::from_git(TIP),
        path: "",
        query: "",
        by_path: false,
        stale: false,
        results: None,
    }
}

fn results<'a>(hits: &'a [Hit<'a>]) -> Results<'a> {
    Results {
        hits,
        stop: None,
        entries: 14,
        text_files: 3,
        binary: 0,
        lfs: 0,
        oversized: 0,
        path_encoding: 0,
    }
}

fn form<'a>(html: &'a str, id: &str) -> &'a str {
    let id_at = html.find(&format!(r#"id="{id}""#)).unwrap();
    let start = html[..id_at].rfind("<form ").unwrap();
    html[start..].split_once("</form>").unwrap().0
}

fn field_names(form: &str) -> Vec<&str> {
    form.split(r#" name=""#)
        .skip(1)
        .map(|field| field.split_once('"').unwrap().0)
        .collect()
}

#[test]
fn search_only_renders_for_visible_repositories_with_search_enabled() {
    let repos = [slug("working")];
    let view = chrome(Locale::En, &repos);
    assert_eq!(
        render(view, search(slug("private"))).unwrap_err(),
        Denial::UnknownRepository
    );
    let mut data = search(repos[0]);
    data.repo.features.search = false;
    assert_eq!(render(view, data).unwrap_err(), Denial::UnknownRepository);
    data.repo.features.search = true;
    assert!(
        render(view, data)
            .unwrap()
            .contains(r#"id="repo-search-form""#)
    );
}

#[test]
fn branch_get_and_pinned_post_use_only_the_expected_fields() {
    let repos = [slug("working")];
    let view = chrome(Locale::En, &repos);
    let branch = "feature/тест&\"";
    let branches = ["z-last", branch, "a-first"];
    let path = r#"src/<script>&""#;
    let query = r#"literal-only &"><script>bad</script>"#;
    let data = Search {
        branch,
        branches: &branches,
        path,
        query,
        by_path: true,
        ..search(repos[0])
    };
    let html = render(view, data).unwrap();

    let select = form(&html, "repo-search-branch");
    assert!(select.contains(r#"action="/r/working/search" method="get""#));
    assert_eq!(field_names(select), ["path", "branch"]);
    assert!(select.contains(&format!(r#"name="path" value="{}""#, escape(path))));
    assert!(select.contains(&format!(
        r#"<option value="{}" selected>{}</option>"#,
        escape(branch),
        escape(branch)
    )));
    assert!(select.find("a-first").unwrap() < select.find("z-last").unwrap());

    let post = form(&html, "repo-search-form");
    assert!(post.contains(r#"method="post" action="/r/working/search""#));
    assert_eq!(
        field_names(post),
        ["csrf", "branch", "expected_tip", "query", "mode", "path"]
    );
    assert!(post.contains(&format!(r#"name="csrf" value="{CSRF}""#)));
    assert!(post.contains(&format!(r#"name="expected_tip" value="{TIP}""#)));
    assert!(post.contains(&format!(
        r#"name="query" value="{}" maxlength="128""#,
        escape(query)
    )));
    assert!(post.contains(r#"aria-describedby="repo-search-literal""#));
    assert!(post.contains("Up to 256 UTF-8 bytes."));
    assert!(post.contains(r#"<option value="path" selected>"#));
    assert!(post.contains(r#"<option value="content">"#));
    assert!(!html.contains("<script>"));
    assert!(!html.contains("query="));
    assert!(html.contains(r#"href="/r/working/search?branch=feature%2F%D1%82%D0%B5%D1%81%D1%82%26%22" aria-current="page""#));
    assert!(html.contains(&format!(r#"<code title="{TIP}">123456789012</code>"#)));
    assert!(html.contains("Search reads up to 4 MiB of text and 128 KiB per file."));
    assert_eq!(
        field_names(form(
            &render(view, search(repos[0])).unwrap(),
            "repo-search-branch"
        )),
        ["branch"]
    );
}

#[test]
fn escaped_matches_link_to_the_snapshot_and_share_source_line_bounds() {
    let repos = [slug("working")];
    let hits = [
        Hit {
            path: "docs/<file>&#é.txt",
            line: Some(4096),
            snippet: Some(("before <", "x<&>", "\"after")),
        },
        Hit {
            path: "b.txt",
            line: Some(4097),
            snippet: None,
        },
        Hit {
            path: "literal.txt",
            line: Some(0),
            snippet: None,
        },
    ];
    let data = Search {
        branch: "feature/x y",
        branches: &["feature/x y"],
        results: Some(Results {
            stop: Some("results"),
            binary: 2,
            lfs: 1,
            oversized: 2,
            path_encoding: 1,
            ..results(&hits)
        }),
        ..search(repos[0])
    };
    let en = render(chrome(Locale::En, &repos), data).unwrap();
    assert!(en.contains(&format!(r#"/r/working?branch=feature%2Fx+y&amp;expected_tip={TIP}&amp;path=docs%2F%3Cfile%3E%26%23%C3%A9.txt#L4096"#)));
    assert!(en.contains("docs/&lt;file&gt;&amp;#é.txt</a>"));
    assert!(en.contains(r#"<code>before &lt;<mark class="repo-search-match">x&lt;&amp;&gt;</mark>&quot;after</code>"#));
    assert!(en.contains(r#"<ol id="repo-search-results" class="comment-list">"#));
    assert!(en.contains(
        r#"<p id="repo-search-incomplete"><strong>Partial results:</strong> match limit reached."#
    ));
    assert!(en.contains("Paths checked: 14 · files scanned: 3."));
    assert!(en.contains("Skipped: binary or non-UTF-8 files: 2 · Git LFS pointers: 1 · oversized files: 2 · unsupported paths: 1."));
    assert_eq!(en.matches("#L").count(), 1);
    assert!(en.contains("Line 4097"));
    assert!(!en.contains("docs/<file>"));

    let ru = render(chrome(Locale::Ru, &repos), data).unwrap();
    assert!(ru.contains(r#"<html lang="ru""#));
    assert!(ru.contains("Совпадения"));
    assert!(ru.contains("Путей проверено: 14 · файлов просмотрено: 3."));
    assert!(ru.contains("Строка 4096"));
}

#[test]
fn oversize_encoded_targets_render_as_plain_paths() {
    let repos = [slug("working")];
    let base = format!("/r/working?branch=main&expected_tip={TIP}&path=");
    let exact_path = "x".repeat(4096 - base.len());
    let expanded_path = "é".repeat(800);
    let hits = [
        Hit {
            path: &exact_path,
            line: None,
            snippet: None,
        },
        Hit {
            path: &exact_path,
            line: Some(1),
            snippet: None,
        },
        Hit {
            path: &expanded_path,
            line: None,
            snippet: None,
        },
    ];
    let data = Search {
        results: Some(results(&hits)),
        ..search(repos[0])
    };
    let html = render(chrome(Locale::En, &repos), data).unwrap();
    let exact_uri = escape(&(base + &exact_path));
    assert_eq!(html.matches(&format!(r#"href="{exact_uri}""#)).count(), 1);
    assert_eq!(
        html.matches(r#"<span class="pull-title pr-text" dir="auto">"#)
            .count(),
        2
    );
    assert!(!html.contains("%C3%A9%C3%A9"));
    assert!(!html.contains("#L1"));
    assert!(html.contains(&expanded_path));
}

#[test]
fn empty_or_stale_snapshots_never_publish_results_for_an_unverified_tip() {
    let repos = [slug("working")];
    let view = chrome(Locale::En, &repos);
    let hits = [Hit {
        path: "stale-hit",
        line: None,
        snippet: None,
    }];
    let data = Search {
        query: "pending query",
        results: Some(results(&hits)),
        ..search(repos[0])
    };
    let empty = render(
        view,
        Search {
            branches: &[],
            tip: None,
            ..data
        },
    )
    .unwrap();
    assert!(empty.contains("No files to search"));
    assert!(!empty.contains("repo-search-form"));
    assert!(!empty.contains("repo-search-branch"));
    assert!(!empty.contains("stale-hit"));

    let stale = render(
        view,
        Search {
            stale: true,
            ..data
        },
    )
    .unwrap();
    assert!(stale.contains(r#"class="comparison-note" role="status">The branch moved."#));
    assert!(stale.contains(r#"name="query" value="pending query""#));
    assert!(stale.contains(&format!(r#"name="expected_tip" value="{TIP}""#)));
    assert!(!stale.contains("repo-search-results"));
    assert!(!stale.contains("stale-hit"));

    let no_hits = render(
        view,
        Search {
            by_path: true,
            results: Some(Results {
                stop: Some("<unknown>"),
                ..results(&[])
            }),
            ..data
        },
    )
    .unwrap();
    assert!(no_hits.contains("No matches in the data checked"));
    assert!(no_hits.contains("search limit reached"));
    assert!(no_hits.contains("Paths checked: 14.</p>"));
    assert!(!no_hits.contains("files scanned"));
    assert!(!no_hits.contains("unknown"));
}
