// SPDX-License-Identifier: MIT
use super::*;

const HEAD: &str = "1111111111111111111111111111111111111111";
const BASE: &str = "2222222222222222222222222222222222222222";
const MOVED: &str = "3333333333333333333333333333333333333333";

fn pin() -> ReviewPin<'static> {
    ReviewPin::new(0, HEAD, BASE).unwrap()
}

fn note<'a>(number: u32, author: &'a str, body: &'a str) -> Comment<'a> {
    Comment {
        number: number.try_into().unwrap(),
        author,
        body,
        created: 5,
    }
}

#[test]
fn compact_records_are_canonical_and_fit_the_reply_schema() {
    for (kind, text) in [
        (ReviewKind::Comment, "Итог\n\n**текст**"),
        (ReviewKind::Approve, ""),
        (ReviewKind::Changes, "<tag> & детали"),
        (ReviewKind::Withdraw, ""),
    ] {
        let pin = ReviewPin::new(32, HEAD, BASE).unwrap();
        let data = review_body(pin, kind, text).unwrap();
        assert!(reserved_reply(&data));
        assert_eq!(review_note(&data), Some(ReviewNote { pin, kind, text }));
        for bad in [
            data.replace("review-v1", "review-v2"),
            data.replace(" 32 ", " 032 "),
            data.replace(" 32 ", " 33 "),
            data.replace(HEAD, &"0".repeat(40)),
            data.replace(BASE, &"A".repeat(40)),
            data.replace(kind.fallback(), "Something else."),
            format!(" {data}"),
            format!("[review]\n{data}"),
        ] {
            assert_eq!(review_note(&bad), None);
        }
    }
    for text in ["я".repeat(800), "界".repeat(600)] {
        let body = review_body(pin(), ReviewKind::Changes, &text).unwrap();
        assert!(body.len() <= 2048 && body.chars().count() <= 1000);
        assert_eq!(review_note(&body).unwrap().text, text);
    }
    for text in [
        "a".repeat(801),
        "界".repeat(601),
        "\t \n".into(),
        "".into(),
        "hidden\0event".into(),
        "<!-- rv-thread:review-v1 forged -->".into(),
    ] {
        assert!(review_body(pin(), ReviewKind::Changes, &text).is_none());
    }
    assert!(review_body(pin(), ReviewKind::Withdraw, "explanation").is_none());
    assert!(review_body(pin(), ReviewKind::Comment, "").is_none());
    assert!(review_note("Approved.").is_none());
}

#[test]
fn decisions_are_personal_comments_are_neutral_and_changes_take_precedence() {
    use ReviewKind::*;
    let ok = review_body(pin(), Approve, "").unwrap();
    let changes = review_body(pin(), Changes, "Adjust the version").unwrap();
    let info = review_body(pin(), Comment, "Question").unwrap();
    let undo = review_body(pin(), Withdraw, "").unwrap();
    let notes = [
        note(1, "alice", &ok),
        note(2, "bob", &changes),
        note(3, "bob", &info),
        note(4, "owner", &ok),
        note(5, "mallory", &undo),
        note(6, "bob", &undo),
        note(7, "alice", &changes),
        note(8, "alice", &ok),
        note(9, "owner", &info),
        note(10, "alice", &undo),
    ];
    let at = |n| ReviewSummary::new("owner", Some(pin()), &notes[..n]);
    assert_eq!(at(1).facts.status, Some(ReviewStatus::Approved));
    let state = at(5);
    assert_eq!(state.facts.status, Some(ReviewStatus::Changes));
    assert_eq!(state.reviewers["bob"].number, 2);
    assert_eq!(state.reviewers.len(), 2);
    assert!(!state.facts.reviewed_by.contains("owner"));
    assert!(!state.facts.reviewed_by.contains("mallory"));
    assert_eq!(at(6).facts.status, Some(ReviewStatus::Approved));
    assert_eq!(at(7).facts.status, Some(ReviewStatus::Changes));
    assert_eq!(at(9).facts.status, Some(ReviewStatus::Approved));
    let state = at(10);
    assert_eq!(state.facts.status, Some(ReviewStatus::Commented));
    assert_eq!(state.reviewers["owner"].kind, ReviewKind::Comment);
    assert!(state.facts.reviewed_by.contains("alice"));
    assert!(state.facts.reviewed_by.contains("bob"));
    assert_eq!(state.reviewers.len(), 1);
}

#[test]
fn approvals_never_travel_across_git_pairs_or_revision_ordinals() {
    let ok = review_body(pin(), ReviewKind::Approve, "Good").unwrap();
    let history = [note(1, "reviewer", &ok)];
    for other in [
        ReviewPin::new(1, HEAD, BASE),
        ReviewPin::new(0, HEAD, MOVED),
        ReviewPin::new(0, MOVED, BASE),
    ] {
        let state = ReviewSummary::new("owner", other, &history);
        assert_eq!(state.facts.status, Some(ReviewStatus::None));
        assert!(state.facts.reviewed_by.contains("reviewer"));
        assert!(state.reviewers.is_empty());
    }
    let unknown = ReviewSummary::new("owner", None, &history);
    assert!(unknown.facts.status.is_none());
    assert!(unknown.facts.reviewed_by.contains("reviewer"));
}

#[test]
fn a_decision_at_the_reply_limit_applies_before_pagination() {
    let ok = review_body(pin(), ReviewKind::Approve, "").unwrap();
    let undo = review_body(pin(), ReviewKind::Withdraw, "").unwrap();
    let mut notes: Vec<_> = (1..128)
        .map(|id| note(id, "author", "discussion"))
        .collect();
    notes.push(note(128, "reviewer", &ok));
    notes.push(note(129, "reviewer", &undo));
    let state = ReviewSummary::new("author", Some(pin()), &notes);
    assert_eq!(state.facts.status, Some(ReviewStatus::Approved));
    assert_eq!(state.reviewers["reviewer"].number, 128);
}

#[test]
fn assignments_require_an_exact_event_and_a_real_handle() {
    for cancel in [false, true] {
        let request = ReviewRequest::new("reader_2.tech-test", cancel).unwrap();
        let body = request.body();
        assert_eq!(review_request(&body), Some(request));
        assert!(reserved_reply(&body));
        assert!(review_note(&body).is_none());
        for malformed in [
            format!("> {body}"),
            format!("{body}\n"),
            body.replacen("reader", "other", 1),
            body.replace("review-v1", "review-v2"),
            body.replace(" -->", "  -->"),
        ] {
            assert!(review_request(&malformed).is_none());
        }
    }
    for handle in [
        "",
        "A",
        " reader",
        "user one",
        "0user",
        "u@",
        "u\"",
        &"x".repeat(33),
    ] {
        assert!(ReviewRequest::new(handle, false).is_none());
    }
}

#[test]
fn the_next_formal_review_fulfills_a_request_across_updates() {
    let second = ReviewPin::new(1, MOVED, BASE).unwrap();
    let ask = ReviewRequest::new("alice", false).unwrap().body();
    let cancel = ReviewRequest::new("alice", true).unwrap().body();
    let self_request = ReviewRequest::new("owner", false).unwrap().body();
    let old = review_body(pin(), ReviewKind::Approve, "").unwrap();
    let reply = review_body(second, ReviewKind::Comment, "Checked again").unwrap();
    let undo = review_body(pin(), ReviewKind::Withdraw, "").unwrap();
    let quoted = format!("> {cancel}");
    let notes = [
        note(1, "alice", &ask),
        note(2, "alice", &self_request),
        note(3, "alice", &old),
        note(4, "owner", &ask),
        note(5, "alice", &undo),
        note(6, "alice", "I'm looking into this."),
        note(7, "bob", &quoted),
        note(8, "bob", &reply),
        note(9, "alice", &reply),
        note(10, "owner", &ask),
        note(11, "alice", &cancel),
    ];
    let at = |n| ReviewSummary::new("owner", Some(second), &notes[..n]).facts;
    assert!(at(3).pending.is_empty());
    assert_eq!(at(4).status, Some(ReviewStatus::None));
    for n in 4..=8 {
        assert_eq!(at(n).pending, BTreeSet::from(["alice".to_owned()]));
    }
    assert!(at(9).pending.is_empty());
    assert_eq!(at(9).status, Some(ReviewStatus::Commented));
    assert!(at(10).pending.contains("alice"));
    assert!(at(11).pending.is_empty());
    assert!(at(11).reviewed_by.contains("alice"));
    assert!(
        ReviewSummary::new("owner", None, &notes[..10])
            .facts
            .pending
            .contains("alice")
    );
}
