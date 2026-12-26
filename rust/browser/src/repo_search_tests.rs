// SPDX-License-Identifier: MIT
use super::*;
use std::fs::File;

fn viewer() -> repo_facts::Actor {
    repo_facts::Actor {
        name: "reader".into(),
        role: ui::Role::Reader,
        csrf: "A".repeat(43),
        access: 1,
        visible: vec!["sample".into()],
    }
}

fn form(tip: &str, query: &str) -> String {
    format!(
        "csrf={}&branch=main&expected_tip={tip}&query={query}&mode=content&path=src",
        "A".repeat(43)
    )
}

#[test]
fn post_form_requires_all_fields_and_exact_session_csrf() {
    let tip = "1".repeat(40);
    let form = form(&tip, "%D0%93%2B%2B+a%26b");
    let r = Request::form(form.as_bytes()).unwrap();
    assert_eq!(r.query, "Г++ a&b");
    assert_eq!(r.args().unwrap().len(), 5);
    assert!(r.authorized(&viewer()));
    assert!(!r.authorized(&repo_facts::Actor {
        csrf: "B".repeat(43),
        ..viewer()
    }));
    for bad in [
        format!("{form}&query=extra"),
        format!("{form}&limit=1"),
        form.replace("mode=content", "mode=other"),
        form.replace("branch=main", "branch=..%2Fa"),
        form.replace("path=src", "path=%2Fa"),
        form.replace("path=src", "path=src%2F.."),
        form.replace("path=src", "path=src%00"),
        form.replace("path=src", "path=%ZZ"),
        form.replace(&tip, &"0".repeat(40)),
        form.replace(&tip, &"A".repeat(40)),
        form.replace("&path=src", ""),
        form.replace("query=", "query=%FF"),
        form.replace("query=", "query=%0A"),
        form.replace(&"A".repeat(43), "no"),
        form.replace("query=", &format!("query={}", "x".repeat(128))),
        form.replace("query=", &format!("query={}", "%E2%9C%93".repeat(87))),
    ] {
        assert!(Request::form(bad.as_bytes()).is_none());
    }
}

#[test]
fn search_target_is_read_only_and_queries_are_not_get_parameters() {
    for q in ["", "branch=feature%2Fwork&path=src", "path=src%2F%D0%B4"] {
        let r = Request::open(q).unwrap();
        assert!(r.args().is_none() && r.authorized(&viewer()));
    }
    for q in [
        "query=abc",
        "mode=path",
        "csrf=abcd",
        "branch=main&branch=other",
        "path=%2Ftmp",
        "branch=main&expected_tip=1111111111111111111111111111111111111111",
    ] {
        assert!(Request::open(q).is_none());
    }
    for (path, method) in [
        ("/r/sample/search", "GET"),
        ("/r/sample/search?branch=main", "GET"),
        ("/r/sample/search", "POST"),
    ] {
        assert_eq!(
            owned_fd::lane(path, method),
            Some((owned_fd::Lane::Nested, Some("sample")))
        );
        assert!(!owned_fd::peer_read(path, method, "sample"));
    }
    for (path, method) in [
        ("/r/sample/search", "PUT"),
        ("/r/sample/search/", "GET"),
        ("/r/sample/search?branch=main", "POST"),
        ("/r/sample/search/list", "GET"),
        ("/r/sample/search#x", "GET"),
    ] {
        assert!(owned_fd::lane(path, method).is_none());
    }
}

#[test]
fn no_snapshot_fallback_on_moved_or_deleted_branch() {
    let tip = "1".repeat(40);
    let link = format!("/r/sample?branch=feature%2Fwork&expected_tip={tip}&path=src%2Fa%23b");
    let (slug, target) = repo_facts::parse_code(&link).unwrap();
    assert_eq!(slug, "sample");
    assert_eq!(target.path, "src/a#b");
    assert!(target.moved(&[]));
    assert!(target.moved(&[("main".into(), tip.clone())]));
    assert!(target.moved(&[("feature/work".into(), "2".repeat(40))]));
    assert!(!target.moved(&[("feature/work".into(), tip.clone())]));
    for bad in [
        format!("{link}&expected_tip={tip}"),
        link.replace(&tip, &"0".repeat(40)),
        link.replace(&tip, &"f".repeat(39)),
        link.replace("branch=feature%2Fwork&", ""),
    ] {
        assert!(repo_facts::parse_code(&bad).is_none());
    }
    let request = Request::form(form(&tip, "abc").as_bytes()).unwrap();
    let fresh = [("main".into(), "2".repeat(40))];
    let html = render(&viewer(), slug, ui::Locale::En, &fresh, &request, None).unwrap();
    assert!(html.contains("role=\"status\"") && html.contains(&fresh[0].1));
    assert!(!html.contains(&tip) && !html.contains("repo-search-results"));
    assert!(render(
        &viewer(),
        "invisible",
        ui::Locale::En,
        &fresh,
        &request,
        None
    )
    .is_none());
}

#[test]
fn scans_do_not_burst_after_a_worker_restart() {
    let now = Instant::now();
    let mut gate = ScanGate(now);
    assert!(!gate.reserve(now));
    assert!(!gate.reserve(now + INTERVAL - Duration::from_millis(1)));
    assert!(gate.reserve(now + INTERVAL));
    assert!(!gate.reserve(now + INTERVAL));
    assert!(gate.reserve(now + INTERVAL * 2));
}

#[test]
fn actual_registered_git_search_highlights_unicode_without_markup() {
    let Ok(root) = std::env::var("RV_UI_CODE_QA_ROOT") else {
        return;
    };
    let registration =
        std::fs::read(std::path::Path::new(&root).join(".rv-forge-registration")).unwrap();
    let open = || File::open(&root).unwrap();
    let stop = Instant::now() + Duration::from_secs(5);
    let raw = rv_git::prepare_read(
        open(),
        &registration,
        rv_git::ReadOp::Branches,
        &vec![],
        stop,
    )
    .unwrap()
    .finish(open(), &registration, stop, || true)
    .unwrap();
    let branches = repo_facts::decode_branches(&raw).unwrap();
    let tip = &branches.iter().find(|(b, _)| b == "main").unwrap().1;
    let request = Request::form(form(tip, "%3Cscript%3E").as_bytes()).unwrap();
    let result = rv_git::prepare_read(
        open(),
        &registration,
        rv_git::ReadOp::SearchPage,
        &request.args().unwrap(),
        stop,
    )
    .unwrap()
    .finish_search(open(), &registration, stop, || true)
    .unwrap();
    let html = render(
        &viewer(),
        "sample",
        ui::Locale::Ru,
        &branches,
        &request,
        Some(&result),
    )
    .unwrap();
    assert!(html.contains("проверка <mark class=\"repo-search-match\">&lt;script&gt;</mark>"));
    assert!(!html.contains("<script>"));
    assert!(html.contains(&format!(
        "?branch=main&amp;expected_tip={tip}&amp;path=src%2F"
    )));
    assert!(html.contains(".rs#L1\""));
    let other = [("main".into(), "2".repeat(40))];
    assert!(render(
        &viewer(),
        "sample",
        ui::Locale::Ru,
        &other,
        &request,
        Some(&result)
    )
    .is_none());
    let by_path = Request::form(
        form(tip, "%D0%B4")
            .replace("mode=content", "mode=path")
            .as_bytes(),
    )
    .unwrap();
    let paths = rv_git::prepare_read(
        open(),
        &registration,
        rv_git::ReadOp::SearchPage,
        &by_path.args().unwrap(),
        stop,
    )
    .unwrap()
    .finish_search(open(), &registration, stop, || true)
    .unwrap();
    let html = render(
        &viewer(),
        "sample",
        ui::Locale::En,
        &branches,
        &by_path,
        Some(&paths),
    )
    .unwrap();
    assert!(html.contains("src/деталь.rs") && !html.contains("#L1") && !html.contains("<mark"));
}
