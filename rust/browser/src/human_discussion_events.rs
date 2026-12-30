// SPDX-License-Identifier: MIT
//! Discussion event wire metadata for the transactional human outbox.

pub enum RootEvent {
    Category { category: i64, kind: &'static str },
    Topic { topic: i64, category: i64 },
    Reply { topic: i64, reply: i64, parent: Option<i64> },
    Answer { topic: i64, answer: Option<i64> },
    Lock { topic: i64, locked: bool, audit: i64 },
    Hidden { topic: i64, reply: Option<i64>, audit: i64, cleared: bool },
}

fn nullable(n: Option<i64>) -> String {
    n.map_or_else(|| "null".into(), |n| n.to_string())
}

impl RootEvent {
    pub fn metadata(self) -> (&'static str, String, String) {
        match self {
            Self::Category { category, kind } => (
                "discussion.category.created", format!("category:{category}"),
                format!(r#"{{"category":{category},"category_kind":"{kind}"}}"#),
            ),
            Self::Topic { topic, category } => (
                "discussion.topic.created", format!("topic:{topic}"),
                format!(r#"{{"category":{category},"topic":{topic}}}"#),
            ),
            Self::Reply { topic, reply, parent } => (
                "discussion.reply.created", format!("reply:{topic}:{reply}"),
                format!(r#"{{"parent":{},"reply":{reply},"topic":{topic}}}"#, nullable(parent)),
            ),
            Self::Answer { topic, answer } => (
                "discussion.answer.changed", format!("topic:{topic}"),
                format!(r#"{{"answer":{},"topic":{topic}}}"#, nullable(answer)),
            ),
            Self::Lock { topic, locked, audit } => (
                "discussion.lock.changed", format!("topic:{topic}"),
                format!(r#"{{"audit":{audit},"locked":{locked},"topic":{topic}}}"#),
            ),
            Self::Hidden { topic, reply, audit, cleared } => (
                "discussion.content.hidden",
                reply.map_or_else(|| format!("topic:{topic}"), |r| format!("reply:{topic}:{r}")),
                format!(r#"{{"audit":{audit},"cleared_answer":{cleared},"reply":{},"topic":{topic}}}"#, nullable(reply)),
            ),
        }
    }
}
