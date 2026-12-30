// SPDX-License-Identifier: MIT
//! Evaluation of the append-only, server-authored review envelopes. Use only
//! human decisions made by current writers other than the PR author. Decisions
//! on any different revision, source or target cannot satisfy the gate.
use std::collections::BTreeMap;
pub const QUERY: &str = "SELECT c.author,c.body FROM main.pull_request_comments c
 JOIN main.pull_requests p ON p.slug=c.slug AND p.number=c.pr_number
 JOIN main.users u ON c.author=u.username
 LEFT JOIN main.repo_grants g ON g.slug=c.slug AND g.username=u.username
 WHERE c.slug=?1 AND c.pr_number=?2 AND p.status='open' AND c.author<>p.author COLLATE NOCASE
 AND (u.role='owner' OR (u.role='writer' AND g.level='contributor'))
 ORDER BY c.number LIMIT 129";

pub fn approved(
    rows: &[(String, String)],
    revision: u32,
    source: &str,
    target: &str,
    required: i64,
) -> bool {
    if required == 0 {
        return true;
    }
    if rows.len() > 128 || !(1..=6).contains(&required) {
        return false;
    }
    let mut votes = BTreeMap::new();
    let pair = format!("{revision} {source} {target}");
    for (author, body) in rows {
        let Some((header, rendered)) = body
            .strip_prefix("<!-- rv-thread:review-v1 ")
            .and_then(|b| b.split_once(" -->\n"))
        else {
            continue;
        };
        let Some((verb, pin)) = header.split_once(' ') else {
            continue;
        };
        if pin != pair {
            continue;
        }
        match verb {
            "approve" if rendered == "Approved." || rendered.starts_with("Approved.\n\n") => {
                votes.insert(author, true);
            }
            "changes" if rendered.starts_with("Requested changes.\n\n") => {
                votes.insert(author, false);
            }
            "withdraw" if rendered == "Withdrew review." => {
                votes.remove(author);
            }
            _ => {}
        }
    }
    votes.len() as i64 >= required && votes.values().all(|v| *v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn changes_and_withdrawals_follow_the_same_pair() {
        let mut rows = vec![];
        let vote = |name: &str, kind: &str, id: &str, text: &str| {
            (
                name.into(),
                format!("<!-- rv-thread:review-v1 {kind} 1 {id} t -->\n{text}"),
            )
        };
        rows.push(vote("a", "approve", "s", "Approved."));
        assert!(approved(&rows, 1, "s", "t", 1));
        assert!(!approved(&rows, 2, "s", "t", 1));
        assert!(!approved(&rows, 1, "s", "u", 1));
        assert!(!approved(&rows, 1, "s", "t", 2));
        rows.push(vote("b", "changes", "s", "Requested changes.\n\nFix"));
        assert!(!approved(&rows, 1, "s", "t", 1));
        rows.push(vote("b", "withdraw", "x", "Withdrew review."));
        assert!(!approved(&rows, 1, "s", "t", 1));
        rows.push(vote("b", "withdraw", "s", "Withdrew review."));
        assert!(approved(&rows, 1, "s", "t", 1));
        rows.push(vote("a", "withdraw", "s", "Withdrew review."));
        assert!(!approved(&rows, 1, "s", "t", 1));
    }
}
