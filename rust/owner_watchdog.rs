// SPDX-License-Identifier: MIT
//! The subordinate processes start before READY. They must survive a full
//! epoch, including final verification of a transfer admitted just before
//! the owner's 240-second admission deadline. EOF is the normal stop signal.
use std::time::Duration;

pub const READY_TIMEOUT: Duration = Duration::from_secs(60);
pub const EPOCH_TIMEOUT: Duration = Duration::from_secs(450);
pub const WORKER_TIMEOUT: Duration =
    Duration::from_secs(READY_TIMEOUT.as_secs() + EPOCH_TIMEOUT.as_secs());
