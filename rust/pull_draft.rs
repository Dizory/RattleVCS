// SPDX-License-Identifier: MIT
//! Workspace extension for draft pull requests. The auth schema is unchanged.

pub const TABLE: &str = "CREATE TABLE IF NOT EXISTS ws.pull_drafts (
    slug TEXT NOT NULL, number INTEGER NOT NULL CHECK(number BETWEEN 1 AND 2147483647),
    PRIMARY KEY (slug,number)
) STRICT, WITHOUT ROWID";
