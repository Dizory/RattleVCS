// SPDX-License-Identifier: MIT
//! Offline operator example, not a network service.
use rattlevcs_branch_bridge::{BranchPolicy, Change};
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn result(mut args: impl Iterator<Item = OsString>) -> Result<ExitCode, &'static str> {
    let guest = PathBuf::from(args.next().ok_or("guest path required")?);
    let first = args.next().ok_or("mode required")?;
    let (qemu, mode) = if first == "--qemu" {
        (Some(PathBuf::from(args.next().ok_or("emulator path required")?)), args.next().ok_or("mode required")?)
    } else {
        (None, first)
    };
    let flags = mode.as_os_str().as_bytes();
    // Only an operator-facing example; externally exposed callers should
    // construct explicit bounded requests under the repository authorization guard.
    let branches: Vec<OsString> = args.take(257).collect();
    if branches.len() > 256 {
        return Err("too many arguments");
    }
    let branches: Vec<&[u8]> = branches.iter().map(|v| v.as_os_str().as_bytes()).collect();
    let worker = BranchPolicy::new(&guest, qemu.as_deref()).map_err(|_| "invalid installed executable")?;
    let until = Instant::now() + Duration::from_secs(2);
    match flags {
        b"short" | b"wire" => {
            let answers = if flags == b"short" { worker.check_short(&branches, until) } else { worker.check_wire(&branches, until) };
            let answers = answers.map_err(|_| "guest request failed")?;
            for value in &answers {
                println!("{}", if *value { "valid" } else { "invalid" });
            }
            Ok(if answers.iter().all(|&value| value) { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        b"large" => {
            let (candidate, prior) = branches.split_first().ok_or("branch required")?;
            let decision = worker.large_change(candidate, prior, &[], &[], false, until).map_err(|_| "guest request failed")?;
            println!("{decision:?}");
            Ok(if decision == Change::Allowed { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        _ => Err("mode must be short, wire or large"),
    }
}

fn main() -> ExitCode {
    match result(std::env::args_os().skip(1)) {
        Ok(status) => status,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(2)
        }
    }
}
