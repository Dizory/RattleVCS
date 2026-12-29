// SPDX-License-Identifier: MIT
use super::*;
use pr::{ReviewKind, ReviewRequest};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Request {
    pub reviewer: String,
    pub cancel: bool,
}

impl Request {
    pub(super) fn new(reviewer: String, cancel: bool) -> Option<Self> {
        ReviewRequest::new(&reviewer, cancel)?;
        Some(Self { reviewer, cancel })
    }

    pub(super) fn requires_write(&self, actor: &str) -> bool {
        !self.cancel || self.reviewer != actor
    }

    pub(super) fn body(&self) -> String {
        ReviewRequest {
            reviewer: &self.reviewer,
            cancel: self.cancel,
        }
        .body()
    }
}

pub(super) fn transition(
    notes: &[repo_facts::Comment],
    actor: &str,
    seen: usize,
    request: &Request,
) -> Result<Option<i64>, Outcome> {
    let latest = notes.iter().enumerate().rev().find_map(|(index, comment)| {
        if let Some(previous) = pr::review_request(&comment.body) {
            return (previous.reviewer == request.reviewer).then_some((
                index,
                comment,
                Some(previous.cancel),
            ));
        }
        let reviewed = comment.author == request.reviewer
            && pr::review_note(&comment.body).is_some_and(|note| note.kind != ReviewKind::Withdraw);
        reviewed.then_some((index, comment, None))
    });
    if let Some((index, comment, prior_cancel)) = latest {
        let number = i64::from(comment.id.get());
        if index >= seen {
            if comment.author == actor && prior_cancel == Some(request.cancel) {
                return Ok(Some(number));
            }
            return Err(Outcome::Resolved);
        }
        if prior_cancel == Some(false) {
            // A fresh repeat of an already pending ask links to that original request.
            return Ok((!request.cancel).then_some(number));
        }
    }
    if request.cancel {
        return Err(Outcome::Resolved);
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(reviewer: &str, cancel: bool) -> Request {
        Request::new(reviewer.into(), cancel).unwrap()
    }

    fn note(number: u32, author: &str, body: &str) -> repo_facts::Comment {
        repo_facts::Comment {
            id: rv_ui::collab_view::Number::new(number).unwrap(),
            author: author.into(),
            body: body.into(),
            created: 0,
        }
    }

    #[test]
    fn request_retry_is_idempotent_and_other_reviewers_are_independent() {
        let ask = request("reviewer", false);
        let cancel = request("reviewer", true);
        let ask_elsewhere = request("other", false);
        let mut notes = vec![
            note(4, "owner", &ask.body()),
            note(9, "writer", &ask_elsewhere.body()),
            note(10, "reviewer", "ordinary comment"),
        ];
        assert_eq!(transition(&notes, "owner", 0, &ask), Ok(Some(4)));
        assert_eq!(
            transition(&notes, "writer", 0, &ask),
            Err(Outcome::Resolved)
        );
        assert_eq!(transition(&notes, "writer", 1, &ask), Ok(Some(4)));
        assert_eq!(
            transition(&notes, "reviewer", 0, &cancel),
            Err(Outcome::Resolved)
        );
        assert_eq!(transition(&notes, "reviewer", 1, &cancel), Ok(None));
        notes.push(note(11, "reviewer", &cancel.body()));
        assert_eq!(transition(&notes, "reviewer", 3, &cancel), Ok(Some(11)));
        assert_eq!(transition(&notes, "owner", 3, &ask), Err(Outcome::Resolved));
        assert_eq!(
            transition(&notes, "reviewer", 4, &cancel),
            Err(Outcome::Resolved)
        );
        assert_eq!(transition(&notes, "owner", 4, &ask), Ok(None));
    }

    #[test]
    fn any_formal_review_from_the_recipient_except_withdraw_completes_the_request() {
        let ask = request("reviewer", false);
        let cancel = request("reviewer", true);
        let pin = pr::ReviewPin::new(
            4,
            "1111111111111111111111111111111111111111",
            "2222222222222222222222222222222222222222",
        )
        .unwrap();
        let withdraw = pr::review_body(pin, ReviewKind::Withdraw, "").unwrap();
        let verdict =
            pr::review_body(pin, ReviewKind::Comment, "Reviewed on the new version.").unwrap();
        let mut notes = vec![
            note(1, "owner", &ask.body()),
            note(2, "other", &verdict),
            note(3, "reviewer", &withdraw),
        ];
        assert_eq!(transition(&notes, "reviewer", 1, &cancel), Ok(None));
        notes.push(note(4, "reviewer", &verdict));
        assert_eq!(transition(&notes, "owner", 1, &ask), Err(Outcome::Resolved));
        assert_eq!(
            transition(&notes, "reviewer", 4, &cancel),
            Err(Outcome::Resolved)
        );
        assert_eq!(transition(&notes, "owner", 4, &ask), Ok(None));
    }

    #[test]
    fn the_recipient_only_has_a_self_cancel_exception() {
        assert!(request("viewer", false).requires_write("viewer"));
        assert!(request("viewer", true).requires_write("other"));
        assert!(!request("viewer", true).requires_write("viewer"));
    }
}
