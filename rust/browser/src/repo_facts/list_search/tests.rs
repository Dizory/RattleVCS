// SPDX-License-Identifier: MIT
use super::*;

#[test]
fn matching_excerpt_survives_unicode_case_expansion_and_truncation() {
    let source = format!("{}\nİ Пример <текст>\n\n| Status |", "Я".repeat(250));
    let (text, mark) = excerpt(&source, "пример");
    assert_eq!(text, "…İ Пример <текст>…");
    assert_eq!(&text[mark], "Пример");
    let (text, mark) = excerpt(&format!("İ {}", "ж".repeat(777)), &"ж".repeat(200));
    assert_eq!(text, format!("…{}…", "ж".repeat(160)));
    assert_eq!(&text[mark], "ж".repeat(160));
}

fn test_db() -> Db {
    use super::super::{Duration, Instant, SQLITE_OK, ptr, sqlite3_open_v2};
    let mut raw = ptr::null_mut();
    let name = b":memory:\0";
    assert_eq!(
        unsafe { sqlite3_open_v2(name.as_ptr().cast(), &mut raw, 2 | 4, ptr::null()) },
        SQLITE_OK
    );
    Db(raw, Box::new(Instant::now() + Duration::from_secs(3)))
}

fn select<T: Item>(
    rows: Vec<T>,
    q: Query,
    before: Option<Number>,
    actor: &str,
    category: bool,
) -> Option<(Vec<T>, Option<Number>, ListSearch)> {
    // No comment tables: ordinary filters and quoted operators must not
    // initiate a comment read.
    super::select(
        rows,
        q,
        before,
        actor,
        category,
        CommentRows {
            db: &test_db(),
            slug: "sample",
        },
    )
}

fn num(n: u32) -> Number {
    Number::new(n).unwrap()
}

fn query(q: &str, sort: &str) -> Query {
    Query::new(q.to_owned(), sort).unwrap()
}

fn issue_row(
    id: u32,
    title: &str,
    body: &str,
    author: &str,
    state: issue::State,
    count: u32,
) -> Issue {
    Issue {
        id: num(id),
        title: title.into(),
        body: body.into(),
        author: author.into(),
        state,
        count,
        created: 0,
        closed: None,
    }
}

fn ids<T: Item>(rows: &[T]) -> Vec<u32> {
    rows.iter().map(|row| row.row().id.get()).collect()
}

#[test]
fn unicode_phrase_and_literal_tokens_with_last_state_and_author() {
    use issue::State::{Closed, Open};
    let rows = vec![
        issue_row(1, "Передача ФРЕЗЫ", "красная сталь", "alice", Open, 2),
        issue_row(2, "Передача фрезы", "Красная Сталь", "alice", Closed, 1),
        issue_row(
            3,
            "Передача фрезы",
            "красная листовая сталь",
            "alice",
            Closed,
            0,
        ),
        issue_row(4, "Передача фрезы", "красная сталь", "bob", Closed, 5),
        issue_row(
            5,
            "a \"broken word",
            "is:merged author: head:feature #12 is:open",
            "bob",
            Open,
            0,
        ),
    ];
    let q = r#"ФРЕЗЫ  "красная сталь" is:open author:bob is:closed author:@me"#;
    let (page, next, search) = select(
        rows.clone(),
        query(&format!("  {q} "), ""),
        None,
        "alice",
        false,
    )
    .unwrap();
    assert_eq!(ids(&page), [2]);
    assert!(next.is_none());
    assert_eq!(
        (
            &search.q[..],
            &search.sort[..],
            &search.state[..],
            search.mine
        ),
        (q, "newest", "closed", true)
    );
    assert_eq!(
        search.counts,
        BTreeMap::from([("all".into(), 2), ("closed".into(), 1), ("open".into(), 1)])
    );
    assert_eq!(
        search.state_q["all"],
        r#"ФРЕЗЫ "красная сталь" author:bob author:@me"#
    );
    assert_eq!(
        search.state_q["open"],
        r#"ФРЕЗЫ "красная сталь" author:bob author:@me is:open"#
    );
    assert_eq!(
        search.mine_q.as_deref(),
        Some(r#"ФРЕЗЫ "красная сталь" is:open is:closed"#)
    );

    for q in [
        "is:merged author: head:feature",
        "\"#12\" \"is:open\"",
        "\"broken word",
        "IS:open",
    ] {
        let (page, _, search) = select(rows.clone(), query(q, ""), None, "alice", false).unwrap();
        assert_eq!(ids(&page), [5], "{q}");
        assert_eq!(search.state, "all");
    }
    for q in ["#2 #1", r#"ФРЕЗЫ "красная сталь" #3"#] {
        let (page, _, _) = select(rows.clone(), query(q, ""), None, "alice", false).unwrap();
        assert!(page.is_empty(), "{q}");
    }
    let (page, _, search) = select(rows, query("author:BOB #4", ""), None, "alice", false).unwrap();
    assert_eq!(ids(&page), [4]);
    assert_eq!(search.mine_q.as_deref(), Some("#4 author:@me"));
}

#[test]
fn negated_filters_compose_and_toggles_reset_both_polarities() {
    use issue::State::{Closed, Open};
    let rows = vec![
        issue_row(1, "Title", "", "alice", Open, 1),
        issue_row(2, "Title", "", "alice", Closed, 2),
        issue_row(3, "Title", "", "alice", Closed, 3),
        issue_row(4, "Title", "", "alice", Open, 2),
        issue_row(5, "Title", "", "bob", Open, 0),
        issue_row(6, "Title", "", "carol", Closed, 0),
    ];
    let q = "is:closed is:open -is:open author:bob author:@me -author:BOB -#4 -comments:>=3";
    let (page, _, search) = select(rows.clone(), query(q, ""), None, "alice", false).unwrap();
    assert!(page.is_empty());
    assert_eq!(search.state, "");
    assert_eq!(search.counts["all"], 2);
    assert_eq!(search.counts["closed"], 1);
    assert_eq!(search.counts["open"], 1);
    let reset = "author:bob author:@me -author:BOB -#4 -comments:>=3";
    assert_eq!(search.state_q["all"], reset);
    assert_eq!(search.state_q["closed"], format!("{reset} is:closed"));
    assert!(!search.mine);
    assert_eq!(
        search.mine_q.as_deref(),
        Some("is:closed is:open -is:open -#4 -comments:>=3 author:@me")
    );
    for (q, expected) in [
        (search.state_q["all"].as_str(), vec![2, 1]),
        (search.state_q["closed"].as_str(), vec![2]),
        ("-author:BoB -author:@me", vec![6]),
        ("-is:closed -is:open", vec![]),
        ("-#1 -#2 -comments:>=3 -comments:<1", vec![4]),
        ("-comments:1 -comments:>2 -comments:<=0", vec![4, 2]),
        ("#2 -#2", vec![]),
    ] {
        let (page, _, search) = select(rows.clone(), query(q, ""), None, "alice", false).unwrap();
        assert_eq!(ids(&page), expected, "{q}");
        assert!(search.comment_hits.is_empty());
    }
}

#[test]
fn unrecognized_and_quoted_exclusions_remain_literal() {
    let text = "-needle -two words -in:comments --author:alice -author:alice \
        -commenter: -comments:2147483648 -#0 -is:merged -is:all -IS:open -head:main";
    let q = r#"-needle -"two words" -in:comments --author:alice "-author:alice" -commenter: -comments:2147483648 -#0 -is:merged -is:all -IS:open -head:main"#;
    let rows = vec![issue_row(1, text, "", "alice", issue::State::Open, 1)];
    let (page, _, search) = select(rows, query(q, ""), None, "alice", false).unwrap();
    assert_eq!(ids(&page), [1]);
    assert_eq!(search.state, "all");
    assert_eq!(search.state_q["all"], q);
    assert_eq!(search.mine_q, Some(format!("{q} author:@me")));
}

fn pull(id: u32, source: &str, target: &str, state: pr::State, count: u32) -> Pull {
    Pull {
        id: num(id),
        title: "PR title".into(),
        body: "description".into(),
        author: "alice".into(),
        source: source.into(),
        target: target.into(),
        src: "a".repeat(40),
        dst: "b".repeat(40),
        merged: None,
        merged_by: None,
        state,
        draft: false,
        created: 0,
        publication: pr::Publication::None,
        count,
        reviews: None,
        candidates: Vec::new(),
    }
}

#[test]
fn pull_branches_are_case_sensitive_and_closed_excludes_merged() {
    use pr::State::{Closed, Merged, Open};
    let rows = || {
        let draft = Pull { draft: true, ..pull(1, "Feature/Part", "main", Open, 3) };
        vec![
            draft,
            pull(2, "Feature/Part", "main", Merged, 3),
            pull(3, "Feature/Part", "main", Closed, 1),
            pull(4, "feature/Part", "main", Closed, 2),
            pull(5, "Feature/Part", "Main", Open, 0),
        ]
    };
    let (page, _, search) = select(
        rows(),
        query("head:Feature/Part base:main is:closed", ""),
        None,
        "alice",
        false,
    )
    .unwrap();
    assert_eq!(ids(&page), [3]);
    assert_eq!(
        search.counts,
        BTreeMap::from([
            ("all".into(), 3),
            ("closed".into(), 1),
            ("draft".into(), 1),
            ("merged".into(), 1),
            ("open".into(), 1)
        ])
    );
    let (page, _, _) = select(
        rows(),
        query(&search.state_q["merged"], ""),
        None,
        "alice",
        false,
    )
    .unwrap();
    assert_eq!(ids(&page), [2]);
    let (page, _, _) = select(rows(), query(&search.state_q["draft"], ""), None, "alice", false).unwrap();
    assert_eq!(ids(&page), [1]);
    let (page, _, _) = select(
        rows(),
        query("head:Feature/Part head:feature/Part", "comments"),
        None,
        "alice",
        false,
    )
    .unwrap();
    assert!(page.is_empty());
    let (page, _, _) =
        select(rows(), query("base:main", "comments"), None, "alice", false).unwrap();
    assert_eq!(ids(&page), [2, 1, 4, 3]);
    let (page, _, _) = select(rows(), query("base:main", "fewest"), None, "alice", false).unwrap();
    assert_eq!(ids(&page), [3, 4, 2, 1]);
    let (page, _, search) = select(
        rows(),
        query("-head:feature/Part -base:Main -is:merged -is:closed", ""),
        None,
        "alice",
        false,
    )
    .unwrap();
    assert_eq!(ids(&page), [1]);
    assert_eq!(search.counts["all"], 3);
    assert_eq!(search.counts["closed"], 1);
    assert_eq!(search.counts["merged"], 1);
}

#[test]
fn pull_review_filters_distinguish_current_status_from_review_history() {
    use pr::ReviewStatus::{Approved, Changes, Commented};
    use pr::State::{Closed, Merged, Open};
    let rows = || {
        let with_reviews = |mut pull: Pull, status, reviewers: &[&str], pending: &[&str]| {
            pull.reviews = Some(pr::ReviewFacts {
                version: None,
                reviewed_by: reviewers.iter().map(|name| (*name).to_owned()).collect(),
                status,
                pending: pending.iter().map(|name| (*name).to_owned()).collect(),
            });
            pull
        };
        vec![
            with_reviews(
                pull(1, "topic", "main", Open, 1),
                Some(Approved),
                &["Alice"],
                &["BOB"],
            ),
            with_reviews(
                pull(2, "topic", "main", Closed, 2),
                Some(Approved),
                &["Carol"],
                &["alice"],
            ),
            with_reviews(
                pull(3, "topic", "main", Open, 2),
                Some(Changes),
                &["BOB"],
                &["ALICE"],
            ),
            with_reviews(
                pull(4, "topic", "main", Merged, 1),
                Some(Commented),
                &["Alice"],
                &["alice"],
            ),
            with_reviews(
                pull(5, "topic", "main", Open, 2),
                Some(pr::ReviewStatus::None),
                &["Alice", "Bob"],
                &["Alice"],
            ),
            pull(6, "topic", "main", Open, 0),
            pull(7, "topic", "main", Open, 2),
            with_reviews(pull(8, "topic", "main", Open, 2), None, &["Alice"], &[]),
        ]
    };
    for (q, expected) in [
        ("review:approved", vec![2, 1]),
        ("review:changes_requested", vec![3]),
        ("review:commented", vec![4]),
        ("review:none", vec![6, 5]),
        ("reviewed-by:@me", vec![8, 5, 4, 1]),
        ("reviewed-by:bOb", vec![5, 3]),
        ("review:none reviewed-by:ALICE", vec![5]),
        ("-review:approved", vec![6, 5, 4, 3]),
        ("-review:none -review:changes_requested", vec![4, 2, 1]),
        ("review:approved -reviewed-by:@me", vec![2]),
        ("reviewed-by:@me -reviewed-by:bob", vec![8, 4, 1]),
        ("review-requested:@me", vec![5, 3]),
        ("review-requested:bOb", vec![1]),
        (
            "review-requested:alicE reviewed-by:@me review:none",
            vec![5],
        ),
        ("review-requested:@me -reviewed-by:@me", vec![3]),
        ("review-requested:@me -review-requested:ALICE", vec![]),
        ("-review-requested:@me -reviewed-by:@me", vec![7, 6, 2]),
        ("review:approved -review-requested:@me", vec![2, 1]),
        (r#""review-requested:@me""#, vec![]),
        ("review:approved review:commented", vec![]),
        ("review:unknown", vec![]),
        (r#""review:none""#, vec![]),
    ] {
        let (page, _, search) = select(rows(), query(q, ""), None, "alice", false).unwrap();
        assert_eq!(ids(&page), expected, "{q}");
        assert_eq!(search.counts["all"] as usize, expected.len(), "{q}");
        assert!(search.comment_hits.is_empty(), "{q}");
    }
    let (page, _, search) = select(
        rows(),
        query("is:open review:approved", ""),
        None,
        "alice",
        false,
    )
    .unwrap();
    assert_eq!(ids(&page), [1]);
    assert_eq!(search.counts["open"], 1);
    assert_eq!(search.counts["closed"], 1);
    assert_eq!(search.state_q["closed"], "review:approved is:closed");
}

#[test]
fn pull_review_qualifiers_remain_literal_on_other_records() {
    let q = "review:approved -review:none reviewed-by:@me -reviewed-by:alice review-requested:@me -review-requested:bob";
    let issues = vec![issue_row(1, q, "", "alice", issue::State::Open, 0)];
    let mut discussion = topic(1, discussion::Kind::Discussion, false, false, false);
    discussion.title = q.to_owned();
    let (page, _, search) = select(issues, query(q, ""), None, "alice", false).unwrap();
    assert_eq!(ids(&page), [1]);
    assert!(search.review_q.is_empty());
    let (page, _, search) = select(vec![discussion], query(q, ""), None, "alice", false).unwrap();
    assert_eq!(ids(&page), [1]);
    assert!(search.review_q.is_empty());
}

#[test]
fn pull_review_links_replace_only_their_own_filters() {
    let q = r#"head:topic "review-requested:@me" reviewed-by:@me review-requested:bob -review-requested:@me -review:approved"#;
    let (_, _, search) =
        select(Vec::<Pull>::new(), query(q, "oldest"), None, "alice", false).unwrap();
    assert_eq!(search.sort, "oldest");
    let options = &search.review_q;
    assert_eq!(
        options
            .iter()
            .rev()
            .take(2)
            .map(|option| option.0)
            .collect::<Vec<_>>(),
        ["requested", "me"]
    );
    let option = |key| options.iter().find(|option| option.0 == key).unwrap();
    assert_eq!(
        option("approved").1,
        r#"head:topic "review-requested:@me" reviewed-by:@me review-requested:bob -review-requested:@me review:approved"#
    );
    assert_eq!(
        option("requested").1,
        r#"head:topic "review-requested:@me" reviewed-by:@me review-requested:bob -review:approved review-requested:@me"#
    );
    assert!(!option("requested").2);
    let options = Filter::new(&option("requested").1, Kind::Pull)
        .unwrap()
        .review_links();
    let (_, without, selected) = options.last().unwrap();
    assert_eq!(
        without,
        r#"head:topic "review-requested:@me" reviewed-by:@me review-requested:bob -review:approved"#
    );
    assert!(*selected);
}

fn topic(id: u32, kind: discussion::Kind, locked: bool, accepted: bool, hidden: bool) -> Topic {
    Topic {
        id: num(id),
        category: "Questions".into(),
        kind,
        title: "Question".into(),
        body: "Test topic description".into(),
        author: "alice".into(),
        created: 0,
        locked,
        hidden,
        accepted: accepted.then_some(num(1)),
        count: if hidden {
            99
        } else if id == 1 {
            3
        } else {
            0
        },
    }
}

#[test]
fn discussion_statuses_exclude_hidden_and_ignore_non_qa_answer_fields() {
    use discussion::Kind::{Discussion, Qa};
    let rows = || {
        vec![
            topic(1, Qa, true, true, false),
            topic(2, Qa, false, false, false),
            topic(3, Discussion, true, true, false),
            topic(4, Qa, true, true, true),
        ]
    };
    let (page, _, search) = select(rows(), Query::default(), None, "alice", false).unwrap();
    assert_eq!(ids(&page), [4, 3, 2, 1]);
    assert_eq!(
        search.counts,
        BTreeMap::from([
            ("all".into(), 4),
            ("answered".into(), 1),
            ("unanswered".into(), 1),
            ("locked".into(), 2)
        ])
    );
    for (q, expected) in [
        ("is:answered", vec![1]),
        ("is:unanswered", vec![2]),
        ("is:locked", vec![3, 1]),
        ("-is:unanswered", vec![3, 1]),
        ("-is:answered -is:locked", vec![2]),
        ("author:@me", vec![3, 2, 1]),
        ("Question", vec![3, 2, 1]),
    ] {
        let (page, _, search) = select(rows(), query(q, ""), None, "alice", false).unwrap();
        assert_eq!(ids(&page), expected, "{q}");
        assert_eq!(search.counts["all"], 3);
    }
    let (page, _, _) = select(rows(), query("", "comments"), None, "alice", false).unwrap();
    assert_eq!(ids(&page), [1, 4, 3, 2]);
    let (page, _, search) = select(rows(), Query::default(), None, "alice", true).unwrap();
    assert_eq!(ids(&page), [3, 2, 1]);
    assert_eq!(search.counts["all"], 3);
}

#[test]
fn before_tracks_pages_in_each_order_and_handles_disappearing_cursors() {
    let rows = || {
        (1..=65)
            .map(|id| issue_row(id, "Title", "", "alice", issue::State::Open, 0))
            .collect::<Vec<_>>()
    };
    for (sort, first, second, third) in [
        ("newest", 46, 26, 6),
        ("oldest", 20, 40, 60),
        ("comments", 46, 26, 6),
        ("fewest", 46, 26, 6),
    ] {
        let (page, cursor, a) = select(rows(), query("", sort), None, "alice", false).unwrap();
        assert_eq!(page.len(), PAGE);
        assert_eq!(cursor, Some(num(first)));
        assert!(!a.has_previous);
        assert_eq!(a.prev_before, None);
        let (page, cursor, b) = select(rows(), query("", sort), cursor, "alice", false).unwrap();
        assert_eq!(page.len(), PAGE);
        assert_eq!(cursor, Some(num(second)));
        assert!(b.has_previous);
        assert_eq!(b.prev_before, None);
        let (_, cursor, c) = select(rows(), query("", sort), cursor, "alice", false).unwrap();
        assert_eq!(cursor, Some(num(third)));
        assert!(c.has_previous);
        assert_eq!(c.prev_before, Some(num(first)));
        assert_eq!(c.counts["all"], 65);
    }
    let missing = || rows().into_iter().filter(|row| row.id != num(46)).collect();
    let (page, next, _) = select(
        missing(),
        query("", "newest"),
        Some(num(46)),
        "alice",
        false,
    )
    .unwrap();
    assert_eq!(ids(&page), (26..=45).rev().collect::<Vec<_>>());
    assert_eq!(next, Some(num(26)));
    for sort in ["oldest", "comments", "fewest"] {
        let (page, next, search) =
            select(missing(), query("", sort), Some(num(46)), "alice", false).unwrap();
        assert!(page.is_empty() && next.is_none(), "{sort}");
        assert!(search.has_previous);
        assert!(search.prev_before.is_none());
    }
}

#[test]
fn unrenderable_toggles_are_omitted_at_both_query_limits() {
    for q in ["я".repeat(256), vec!["word"; QUERY_TOKENS].join(" ")] {
        let (_, _, search) =
            select(Vec::<Issue>::new(), query(&q, ""), None, "alice", false).unwrap();
        assert_eq!(search.state_q, BTreeMap::from([("all".into(), q)]));
        assert!(search.mine_q.is_none());
    }
    assert!(Query::new("я".repeat(257), "").is_none());
    assert!(Query::new(vec!["word"; QUERY_TOKENS + 1].join(" "), "").is_none());
    assert!(Query::new("a\t b".into(), "").is_none());
}

#[test]
fn comment_count_and_exact_field_operators_follow_search_grammar() {
    use issue::State::Open;
    let rows = vec![
        issue_row(1, "Красная сталь in:TITLE", "Токарная", "alice", Open, 0),
        issue_row(2, "Токарная", "Красная сталь", "alice", Open, 1),
        issue_row(
            3,
            "Literal in:comments commenter:alice",
            "comments:2147483648 comments:=0",
            "alice",
            Open,
            2,
        ),
        issue_row(4, "Заголовок", "Описание", "alice", Open, 3),
    ];
    for (q, expected) in [
        ("in:title \"красная сталь\"", vec![1]),
        ("in:body \"красная сталь\"", vec![2]),
        ("in:title in:body \"красная сталь\"", vec![2]),
        ("in:body in:title \"красная сталь\"", vec![1]),
        ("in:TITLE", vec![1]),
        ("\"in:comments\" \"commenter:alice\"", vec![3]),
        ("comments:>0000000001", vec![4, 3]),
        ("comments:>=2 comments:<3", vec![3]),
        ("comments:<=0000000001", vec![2, 1]),
        ("comments:0000000000", vec![1]),
        ("comments:2147483648 comments:=0", vec![3]),
        ("comments:2147483647", vec![]),
        ("comments:00000000000", vec![]),
    ] {
        let (page, _, search) = select(rows.clone(), query(q, ""), None, "alice", false).unwrap();
        assert_eq!(ids(&page), expected, "{q}");
        assert!(search.comment_hits.is_empty(), "{q}");
    }
}

#[test]
fn pull_search_indexes_people_and_replies_without_control_records() {
    use Val::{Num, Text};
    let db = test_db();
    db.control(b"CREATE TABLE main.pull_request_comments(slug,pr_number,number,author,body)\0")
        .unwrap();
    let prefix = "[file.txt:+1](/r/sample/pulls/3/files?file=1&line=R1#R1)\n\n";
    let first = format!("{prefix}Please check the width");
    let action = pr::thread_event(prefix, pr::ThreadAction::Resolve, 1);
    for (number, name, body) in [(1, "viewer", first), (2, "editor", action)] {
        db.exec(
            b"INSERT INTO main.pull_request_comments VALUES('sample',3,?1,?2,?3)\0",
            &[Num(number), Text(name), Text(&body)],
        )
        .unwrap();
    }
    let choose = |q| {
        super::select(
            vec![pull(3, "feature", "main", pr::State::Open, 2)],
            query(q, ""),
            None,
            "viewer",
            false,
            CommentRows {
                db: &db,
                slug: "sample",
            },
        )
        .unwrap()
    };
    for q in [
        "in:comments rv-thread",
        "in:comments resolved",
        "commenter:editor",
    ] {
        assert!(choose(q).0.is_empty(), "{q}");
    }
    let (page, _, search) = choose("in:comments width -commenter:editor");
    assert_eq!(ids(&page), [3]);
    assert_eq!(search.comment_hits[&3].0, 1);
}

#[test]
fn pull_review_search_matches_only_user_text_and_projects_clean_excerpts() {
    use Val::{Num, Text};
    let db = test_db();
    db.control(b"CREATE TABLE main.pull_request_comments(slug,pr_number,number,author,body)\0")
        .unwrap();
    let source = "a".repeat(40);
    let target = "b".repeat(40);
    let pin = || pr::ReviewPin {
        version: 1,
        source: &source,
        target: &target,
    };
    let approve = pr::review_body(pin(), pr::ReviewKind::Approve, "").unwrap();
    let changes =
        pr::review_body(pin(), pr::ReviewKind::Changes, "Please smooth the curve").unwrap();
    let invalid = "<!-- rv-thread:invalid -->\n\nservice only";
    let requested = pr::ReviewRequest::new("bob", false).unwrap().body();
    let canceled = pr::ReviewRequest::new("bob", true).unwrap().body();
    for (number, name, body) in [
        (1, "reviewer", approve.as_str()),
        (2, "editor", invalid),
        (3, "alice", changes.as_str()),
        (4, "requester", requested.as_str()),
        (5, "requester", canceled.as_str()),
    ] {
        db.exec(
            b"INSERT INTO main.pull_request_comments VALUES('sample',3,?1,?2,?3)\0",
            &[Num(number), Text(name), Text(body)],
        )
        .unwrap();
    }
    let choose = |q| {
        super::select(
            vec![pull(3, "feature", "main", pr::State::Open, 5)],
            query(q, ""),
            None,
            "alice",
            false,
            CommentRows {
                db: &db,
                slug: "sample",
            },
        )
        .unwrap()
    };
    for q in [
        "in:comments rv-thread",
        "in:comments service",
        "in:comments aaaaaaaa",
        "in:comments bob",
        "commenter:reviewer",
        "commenter:editor",
        "commenter:requester",
    ] {
        assert!(choose(q).0.is_empty(), "{q}");
    }
    let q = "in:comments CURVE commenter:@me -commenter:editor -commenter:reviewer -commenter:requester";
    let (page, _, search) = choose(q);
    assert_eq!(ids(&page), [3]);
    let (id, author, text) = &search.comment_hits[&3];
    assert_eq!(
        (*id, author.as_str(), text.as_str()),
        (3, "alice", "Please smooth the curve")
    );
    assert_eq!(&text[search.comment_marks[&3].clone()], "curve");
}

#[test]
fn first_matching_comment_per_record_is_projected_only_on_the_visible_page() {
    use Val::{Num, Text};
    let db = test_db();
    db.control(b"CREATE TABLE main.issue_comments(slug,issue_number,number,author,body)\0")
        .unwrap();
    let long = format!("Needle {} <markup>", "Я".repeat(165));
    let put = |slug, parent, id, author, body| {
        db.exec(
            b"INSERT INTO main.issue_comments VALUES(?1,?2,?3,?4,?5)\0",
            &[Text(slug), Num(parent), Num(id), Text(author), Text(body)],
        )
        .unwrap();
    };
    for parent in 1..=25 {
        // Store out of number order so selection does not rely on insertion.
        put("sample", parent, 9, "alice", "Needle later");
        put("sample", parent, 2, "Alice", &long);
        put("sample", parent, 1, "bob", "Needle exclusive");
    }
    put("other", 25, 1, "alice", "Cross-repo secret Needle");
    let rows = || {
        (1..=25)
            .map(|id| issue_row(id, "Parent title", "", "alice", issue::State::Open, 3))
            .collect::<Vec<_>>()
    };
    let choose = |q, before| {
        super::select(
            rows(),
            query(q, ""),
            before,
            "alice",
            false,
            CommentRows {
                db: &db,
                slug: "sample",
            },
        )
        .unwrap()
    };

    let q = "in:comments commenter:bob commenter:@me \"NEEDLE\"";
    let (page, next, search) = choose(q, None);
    assert_eq!(ids(&page), (6..=25).rev().collect::<Vec<_>>());
    assert_eq!(next, Some(num(6)));
    assert_eq!(search.counts["all"], 25);
    assert_eq!(
        search.comment_hits.keys().copied().collect::<Vec<_>>(),
        (6..=25).collect::<Vec<_>>()
    );
    assert_eq!(
        search.comment_hits[&25],
        (
            2,
            "Alice".to_owned(),
            format!("Needle {}…", "Я".repeat(153))
        )
    );
    let (page, next, search) = choose(q, next);
    assert_eq!(ids(&page), (1..=5).rev().collect::<Vec<_>>());
    assert!(next.is_none());
    assert_eq!(
        search.comment_hits.keys().copied().collect::<Vec<_>>(),
        (1..=5).collect::<Vec<_>>()
    );

    let (page, _, search) = choose("#25 parent commenter:@me", None);
    assert_eq!(ids(&page), [25]);
    assert_eq!(search.comment_hits[&25].0, 2);
    assert!(choose("#25 needle commenter:@me", None).0.is_empty());
    assert!(
        choose("#25 in:comments needle exclusive commenter:@me", None)
            .0
            .is_empty()
    );
    assert!(
        choose("#25 in:comments cross-repo commenter:@me", None)
            .0
            .is_empty()
    );
    let (_, _, search) = choose("#25 in:comments", None);
    assert_eq!(
        search.comment_hits[&25],
        (1, "bob".to_owned(), "Needle exclusive".to_owned())
    );
    let (_, _, search) = choose("#25 in:comments needle exclusive", None);
    assert_eq!(search.comment_hits[&25].0, 1);
    let (_, _, search) = choose("#25 commenter:@me", None);
    assert_eq!(search.comment_hits[&25].0, 2);
}

#[test]
fn hidden_discussion_replies_and_topics_are_never_read_as_hits() {
    let db = test_db();
    for sql in [
        b"CREATE TABLE main.discussion_topics(slug,number,hidden)\0".as_slice(),
        b"CREATE TABLE main.discussion_replies(slug,topic_number,number,author,body,hidden)\0",
        b"INSERT INTO main.discussion_topics VALUES('sample',1,0),('sample',2,1),('sample',3,0)\0",
        b"INSERT INTO main.discussion_replies VALUES
            ('sample',1,1,'bob','hidden lookup',1),
            ('sample',1,2,'alice','visible answer',0),
            ('sample',2,1,'alice','hidden parent lookup',0),
            ('sample',3,1,'bob','hidden lookup',1),
            ('other',1,1,'alice','other repo',0)\0",
    ] {
        db.control(sql).unwrap();
    }
    let rows = || {
        let mut a = topic(1, discussion::Kind::Qa, false, false, false);
        a.count = 2;
        let mut b = topic(2, discussion::Kind::Qa, false, false, true);
        b.count = 1;
        let mut c = topic(3, discussion::Kind::Qa, false, false, false);
        c.count = 1;
        vec![a, b, c]
    };
    let choose = |q| {
        super::select(
            rows(),
            query(q, ""),
            None,
            "alice",
            false,
            CommentRows {
                db: &db,
                slug: "sample",
            },
        )
        .unwrap()
    };
    for q in [
        "in:comments",
        "commenter:@me",
        "in:comments commenter:@me visible",
    ] {
        let (page, _, search) = choose(q);
        assert_eq!(ids(&page), [1], "{q}");
        assert_eq!(
            search.comment_hits[&1],
            (2, "alice".to_owned(), "visible answer".to_owned())
        );
    }
    for q in ["in:comments lookup", "in:comments other"] {
        assert!(choose(q).0.is_empty(), "{q}");
    }
    let (page, _, search) = choose("comments:>=1");
    assert_eq!(ids(&page), [3, 1]);
    assert!(search.comment_hits.is_empty());
    let (page, _, search) = choose("-commenter:BOB");
    assert_eq!(ids(&page), [3, 1]);
    assert_eq!(search.counts["all"], 2);
    assert!(search.comment_hits.is_empty());
    let (page, _, search) = choose("-commenter:@me");
    assert_eq!(ids(&page), [3]);
    assert!(search.comment_hits.is_empty());

    // Even if a caller bypasses the placeholder filter, SQL excludes both
    // hidden replies and replies attached to a hidden topic.
    let scope = CommentRows {
        db: &db,
        slug: "sample",
    };
    let query = Filter::new("in:comments", Kind::Discussion).unwrap();
    for parent in [2, 3] {
        assert_eq!(
            scope.matching(Kind::Discussion, num(parent), &query, "alice"),
            Some(CommentMatch::Reject)
        );
    }
}

#[test]
fn excluded_commenters_are_checked_after_the_first_hit_and_without_hits() {
    let db = test_db();
    for sql in [
        b"CREATE TABLE main.issue_comments(slug,issue_number,number,author,body)\0".as_slice(),
        b"INSERT INTO main.issue_comments VALUES
            ('sample',1,1,'alice','needle'),
            ('sample',1,2,'Bob','unrelated'),
            ('sample',2,1,'Alice','Needle'),
            ('sample',2,2,'carol','unrelated'),
            ('elsewhere',2,3,'bob','unrelated')\0",
    ] {
        db.control(sql).unwrap();
    }
    let choose = |q| {
        let rows = vec![
            issue_row(1, "Title", "", "alice", issue::State::Open, 2),
            issue_row(2, "Title", "", "bob", issue::State::Closed, 2),
            issue_row(3, "Title", "", "bob", issue::State::Closed, 0),
        ];
        super::select(
            rows,
            query(q, ""),
            None,
            "alice",
            false,
            CommentRows {
                db: &db,
                slug: "sample",
            },
        )
        .unwrap()
    };
    let (page, _, search) = choose("in:comments commenter:@me needle -commenter:BOB");
    assert_eq!(ids(&page), [2]);
    assert_eq!(search.counts["all"], 1);
    assert_eq!(
        search.comment_hits,
        BTreeMap::from([(2, (1, "Alice".into(), "Needle".into()))])
    );
    for (q, expected) in [
        ("-commenter:BOB", vec![3, 2]),
        ("-commenter:BOB -commenter:carol", vec![3]),
        ("-commenter:@me", vec![3]),
        ("-commenter:nobody", vec![3, 2, 1]),
    ] {
        let (page, _, search) = choose(q);
        assert_eq!(ids(&page), expected, "{q}");
        assert!(search.comment_hits.is_empty(), "{q}");
    }
    assert!(choose("commenter:alice -commenter:@me").0.is_empty());
}
