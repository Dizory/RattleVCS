// SPDX-License-Identifier: MIT
use std::{
    fs::DirBuilder,
    io::ErrorKind,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

/// Concurrent test threads can read the same system clock value in WSL.
/// Only ever return a new, private directory we successfully created.
pub fn scratch(suite: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    for _ in 0..128 {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("rv-{suite}-{}-{id}", std::process::id()));
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("Cannot create test directory: {error}"),
        }
    }
    panic!("No free test directory for {suite}")
}
