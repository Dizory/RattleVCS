// SPDX-License-Identifier: MIT
//! Shared limits for web confirmations and server-authored Git objects.
pub fn valid_message(subject: &str, description: &str) -> bool {
    !subject.is_empty()
        && subject.chars().count() <= 128
        && subject == subject.trim()
        && !subject.chars().any(char::is_control)
        && description.chars().count() <= 256
        && description == description.trim()
        && !description
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
}
