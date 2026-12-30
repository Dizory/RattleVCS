// SPDX-License-Identifier: MIT
//! Canonical form routes shared by the owner mux and the borrowed browser.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    IssueCreate,
    IssueComment,
    IssueClose,
    IssueReopen,
    IssueEdit,
    IssueCommentEdit,
    DiscussionCategory,
    DiscussionCreate,
    DiscussionReply,
    DiscussionAnswer,
    DiscussionLock,
    DiscussionUnlock,
    DiscussionHideTopic,
    DiscussionHideReply,
    DiscussionEdit,
    DiscussionReplyEdit,
}

impl Action {
    pub fn from_path(path: &str) -> Option<Self> {
        Some(match path {
            "issues/create" => Self::IssueCreate,
            "issues/comment" => Self::IssueComment,
            "issues/close" => Self::IssueClose,
            "issues/reopen" => Self::IssueReopen,
            "issues/edit" => Self::IssueEdit,
            "issues/edit-comment" => Self::IssueCommentEdit,
            "discussions/category" => Self::DiscussionCategory,
            "discussions/create" => Self::DiscussionCreate,
            "discussions/reply" => Self::DiscussionReply,
            "discussions/answer" => Self::DiscussionAnswer,
            "discussions/lock" => Self::DiscussionLock,
            "discussions/unlock" => Self::DiscussionUnlock,
            "discussions/hide-topic" => Self::DiscussionHideTopic,
            "discussions/hide-reply" => Self::DiscussionHideReply,
            "discussions/edit" => Self::DiscussionEdit,
            "discussions/edit-reply" => Self::DiscussionReplyEdit,
            _ => return None,
        })
    }
}
