// SPDX-License-Identifier: MIT
use rattlevcs_branch_bridge::{BranchPolicy, Change, Error};
use std::path::Path;
use std::time::{Duration, Instant};

fn until() -> Instant { Instant::now() + Duration::from_secs(2) }

#[test]
fn uses_compiled_rattle_guest() {
    let guest = std::env::var_os("RV_BRANCH_GUEST").expect("RV_BRANCH_GUEST must point to the compiled Rattle guest");
    let qemu = std::env::var_os("RV_BRANCH_QEMU");
    let p = BranchPolicy::new(Path::new(&guest), qemu.as_deref().map(Path::new)).unwrap();
    let normal: &[&[u8]] = &[b"main", b"Feature/a", b"feature/b", b"HEAD", b"nonascii\xff"];
    assert_eq!(p.check_short(normal, until()).unwrap(), [true, true, true, false, false]);
    let wire: &[&[u8]] = &[b"refs/heads/feature/a", b"refs/tags/a", b"refs/heads/HEAD"];
    assert_eq!(p.check_wire(wire, until()).unwrap(), [true, false, false]);
    let branches: &[&[u8]] = &[b"main", b"feature/b"];
    assert_eq!(p.collision(b"feature", branches, until()), Ok(true));
    assert_eq!(p.collision(b"feature/a", branches, until()), Ok(false));
    assert_eq!(p.inventory(branches, &[b"feature"], until()), Ok(true));
    assert_eq!(p.inventory(branches, &[b"feature/b"], until()), Ok(false));
    assert_eq!(p.inventory(&[b"main", b"main"], &[], until()), Err(Error::InvalidReply));
    assert_eq!(p.large_change(b"a", &[], &[], &[], false, until()), Ok(Change::CreateMainFirst));
    assert_eq!(p.large_change(b"a", branches, &[], &[b"a"], false, until()), Ok(Change::Conflict));
    assert_eq!(p.large_change(b"a", branches, &[], &[b"a"], true, until()), Ok(Change::Allowed));
    assert_eq!(p.large_change(b"main", branches, &[], &[], false, until()), Ok(Change::Allowed));
    assert_eq!(p.large_change(b"a.lock", branches, &[], &[], false, until()), Ok(Change::InvalidName));
    assert_eq!(p.check_short(&[&[b'x';204]], until()), Err(Error::InvalidInput));
    assert_eq!(p.check_short(&[], Instant::now() - Duration::from_secs(1)), Err(Error::Timeout));
    assert_eq!(BranchPolicy::shadow(p.collision(b"feature", branches, until()), true), Ok(true));
    assert_eq!(BranchPolicy::shadow(p.collision(b"feature", branches, until()), false), Err(Error::Mismatch));
}

#[test]
fn refuses_invalid_worker_configuration() {
    assert_eq!(BranchPolicy::new(Path::new("relative"), None).unwrap_err(), Error::Configuration);
    assert_eq!(BranchPolicy::new(Path::new("/"), None).unwrap_err(), Error::Configuration);
}

#[test]
fn bad_or_slow_local_fixture_gets_no_positive_decision() {
    // These are operator-selected fixed fixtures, never request arguments.
    if let Some(path) = std::env::var_os("RV_BRANCH_BAD_REPLY") {
        let p = BranchPolicy::new(Path::new(&path), None).unwrap();
        assert_eq!(p.check_short(&[b"main"], until()), Err(Error::InvalidReply));
    }
    if let Some(path) = std::env::var_os("RV_BRANCH_SLOW_WORKER") {
        let p = BranchPolicy::new(Path::new(&path), None).unwrap();
        let start = Instant::now();
        assert_eq!(p.check_short(&[b"main"], start+Duration::from_millis(120)), Err(Error::Timeout));
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}

#[test]
#[ignore = "opt-in measurement of process-boundary overhead"]
fn measure_bridge() {
    let guest = std::env::var_os("RV_BRANCH_GUEST").expect("RV_BRANCH_GUEST");
    let qemu = std::env::var_os("RV_BRANCH_QEMU");
    let p = BranchPolicy::new(Path::new(&guest), qemu.as_deref().map(Path::new)).unwrap();
    let mut samples = Vec::new();
    for i in 0..33 {
        let start = Instant::now();
        assert_eq!(p.inventory(&[b"main", b"feature/finish"], &[b"feature"], until()), Ok(true));
        if i >= 3 { samples.push(start.elapsed().as_micros()); }
    }
    samples.sort();
    println!("Rust-to-guest full invocation: p50 {:.3} ms; p95 {:.3} ms across {} calls",
             (samples[14] + samples[15]) as f64 / 2000.0, samples[28] as f64 / 1000.0, samples.len());
}
