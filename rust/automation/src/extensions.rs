// SPDX-License-Identifier: MIT
//! Closed catalogue of first-party extensions. No downloaded code or
//! third-party credentials. Capability checks run at install and dispatch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum App {
    Labels,
    Board,
    Milestones,
}
pub const CATALOGUE: [App; 3] = [App::Labels, App::Board, App::Milestones];
pub const READ_TITLES: i64 = 1;
pub const TRACK_STATE: i64 = 16;

impl App {
    pub fn from_id(id: &str) -> Option<Self> {
        CATALOGUE.into_iter().find(|app| app.id() == id)
    }
    pub fn id(self) -> &'static str {
        match self {
            Self::Labels => "labels",
            Self::Board => "board",
            Self::Milestones => "milestones",
        }
    }
    pub fn required(self) -> i64 {
        READ_TITLES
            | match self {
                Self::Labels => 2,
                Self::Board => 4,
                Self::Milestones => 8,
            }
    }
    pub fn authorized(self, permissions: i64) -> bool {
        permissions == self.required()
            || self == Self::Board && permissions == self.required() | TRACK_STATE
    }
    pub fn accepts(self, permissions: i64, event: &str) -> bool {
        self.authorized(permissions)
            && (event == "issue.opened"
                || permissions & TRACK_STATE != 0
                    && matches!(event, "issue.closed" | "issue.reopened"))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn permission_boundaries_are_not_interchangeable() {
        for app in CATALOGUE {
            assert!(app.accepts(app.required(), "issue.opened"));
            assert!(!app.accepts(app.required(), "issue.closed"));
            assert!(!app.accepts(app.required(), "pr.opened"));
            assert!(!app.authorized(app.required() & !READ_TITLES));
            assert!(!app.authorized(255));
            for other in CATALOGUE {
                assert_eq!(app.authorized(other.required()), app == other);
            }
            assert_eq!(
                app.accepts(app.required() | TRACK_STATE, "issue.reopened"),
                app == App::Board
            );
        }
    }
}
