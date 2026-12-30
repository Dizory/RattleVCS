// SPDX-License-Identifier: MIT
//! Repository counts for the live paired service and its legacy profiles.
pub const MAX_REPOSITORIES: usize = 32;
pub const LEGACY_MAX_REPOSITORIES: usize = 8;

pub const fn repository_capacity(live: bool) -> usize {
    if live {
        MAX_REPOSITORIES
    } else {
        LEGACY_MAX_REPOSITORIES
    }
}
