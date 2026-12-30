// SPDX-License-Identifier: MIT
//! Validate mutation receipts before a CLI reports a write as successful.
use super::{json, text, value, Field};

pub enum Receipt {
    Issue {
        number: Option<i32>,
        open: bool,
    },
    IssueComment {
        issue: i32,
    },
    PullComment {
        pull: i32,
    },
    PullClose {
        pull: i32,
    },
    PullOpen {
        source: String,
        source_oid: String,
        target: String,
        target_oid: String,
    },
}

impl Receipt {
    pub fn validates(&self, repo: &str, body: &[u8]) -> bool {
        let Some(row) = json::response(body) else {
            return false;
        };
        let Some(Field::Int(number)) = value(&row, "number") else {
            return false;
        };
        if !(1..=i64::from(i32::MAX)).contains(number)
            || text(&row, "author").is_none_or(str::is_empty)
        {
            return false;
        }
        let slug = text(&row, "slug");
        let status = text(&row, "status");
        match self {
            Self::Issue {
                number: issue,
                open,
            } => {
                slug == Some(repo)
                    && issue.is_none_or(|issue| i64::from(issue) == *number)
                    && status == Some(if *open { "open" } else { "closed" })
            }
            Self::PullClose { pull } => {
                slug == Some(repo) && *number == i64::from(*pull) && status == Some("closed")
            }
            Self::PullOpen {
                source,
                source_oid,
                target,
                target_oid,
            } => {
                slug == Some(repo)
                    && status == Some("open")
                    && text(&row, "source") == Some(source)
                    && text(&row, "source_oid") == Some(source_oid)
                    && text(&row, "target") == Some(target)
                    && text(&row, "target_oid") == Some(target_oid)
            }
            Self::IssueComment { .. } | Self::PullComment { .. } => {
                let (parent, expected) = match self {
                    Self::IssueComment { issue } => ("issue_number", issue),
                    Self::PullComment { pull } => ("pr_number", pull),
                    _ => return false,
                };
                let agrees = match (value(&row, "slug"), value(&row, parent)) {
                    // Replies from older owners still carry the reply number,
                    // author, normalized body, and timestamp.
                    (None, None) => true,
                    (Some(Field::Text(slug)), Some(Field::Int(id))) => {
                        slug == repo && *id == i64::from(*expected)
                    }
                    _ => false,
                };
                agrees
                    && text(&row, "body").is_some_and(|s| !s.trim().is_empty())
                    && matches!(value(&row, "created_at"), Some(Field::Int(stamp)) if *stamp > 0)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipts_confirm_the_requested_mutation() {
        let close = Receipt::Issue {
            number: Some(4),
            open: false,
        };
        let data = br#"{"slug":"shop","number":4,"status":"closed","author":"owner"}"#;
        assert!(close.validates("shop", data));
        assert!(!close.validates("other", data));
        assert!(!Receipt::Issue {
            number: Some(5),
            open: false
        }
        .validates("shop", data));
        assert!(!Receipt::Issue {
            number: Some(4),
            open: true
        }
        .validates("shop", data));
        let comment = Receipt::IssueComment { issue: 4 };
        assert!(comment.validates("shop", br#"{"number":1,"author":"agent:fixture","body":"QA","created_at":17,"slug":"shop","issue_number":4}"#));
        assert!(comment.validates(
            "shop",
            br#"{"number":1,"author":"agent:fixture","body":"QA","created_at":17}"#
        ));
        assert!(!comment.validates("shop", br#"{"number":1,"author":"agent:fixture","body":"QA","created_at":17,"slug":"shop","issue_number":5}"#));
        assert!(!comment.validates("shop", br#"{"success":true}"#));
    }
}
