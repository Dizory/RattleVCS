// SPDX-License-Identifier: MIT
//! Reaction buttons for one already authorized issue or pull request.
use crate::{csrf, hidden, workspace::bilingual, Chrome, Locale, Slug};
use std::fmt::Write as _;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Issue,
    Pull,
}
impl Kind {
    pub fn from_value(s: &str) -> Option<Self> {
        match s {
            "issue" => Some(Self::Issue),
            "pull" => Some(Self::Pull),
            _ => None,
        }
    }

    pub fn value(self) -> &'static str {
        match self {
            Self::Issue => "issue",
            Self::Pull => "pull",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Emoji {
    Like,
    Heart,
    Eyes,
}
impl Emoji {
    const ALL: [Self; 3] = [Self::Like, Self::Heart, Self::Eyes];

    pub fn from_value(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.value() == s)
    }

    pub fn value(self) -> &'static str {
        match self {
            Self::Like => "like",
            Self::Heart => "heart",
            Self::Eyes => "eyes",
        }
    }

    fn caption(self, locale: Locale) -> (&'static str, &'static str) {
        use Emoji::*;
        match self {
            Like => ("👍", bilingual(locale, "Нравится", "Thumbs up")),
            Heart => ("❤️", bilingual(locale, "Сердце", "Heart")),
            Eyes => ("👀", bilingual(locale, "Интересно", "Eyes")),
        }
    }
}

pub struct Tally {
    pub emoji: Emoji,
    pub count: u32,
    pub mine: bool,
}

pub fn render(
    chrome: Chrome<'_>,
    repo: Slug<'_>,
    kind: Kind,
    number: u32,
    tallies: &[Tally],
    writable: bool,
) -> String {
    if !chrome.visible_repos.contains(&repo) || (!writable && tallies.is_empty()) {
        return String::new();
    }
    let l = chrome.locale;
    let label = bilingual(l, "Реакции", "Reactions");
    let mut html = format!(
        r#"<div class="record-reactions" id="reactions" role="group" aria-label="{label}">"#
    );
    for emoji in Emoji::ALL {
        let current = tallies.iter().find(|t| t.emoji == emoji);
        let (icon, name) = emoji.caption(l);
        let count = current.map_or(0, |t| t.count);
        let mine = current.is_some_and(|t| t.mine);
        if writable {
            let _ = write!(
                html,
                r#"<form method="post" action="{}/reactions">{}{}{}{}{}{}
                    <button class="btn" type="submit" aria-label="{name} · {count}" aria-pressed="{mine}" title="{name} · {count}">
                      <span aria-hidden="true">{icon}</span> <span>{count}</span>
                    </button></form>"#,
                repo.url(),
                csrf(chrome.session.csrf),
                hidden("action", "set"),
                hidden("kind", kind.value()),
                hidden("number", &number.to_string()),
                hidden("emoji", emoji.value()),
                hidden("on", if mine { "0" } else { "1" })
            );
        } else if count > 0 {
            let _ = write!(
                html,
                r#"<span class="record-reaction" aria-label="{name} · {count}"><span aria-hidden="true">{icon}</span> {count}</span>"#
            );
        }
    }
    html.push_str("</div>");
    html
}
