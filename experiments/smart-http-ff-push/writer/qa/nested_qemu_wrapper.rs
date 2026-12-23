// SPDX-License-Identifier: MIT
//! Local fixture only; never an application loader. Paths must name the
//! independently validated host qemu-aarch64 and actual ARM-host qemu-x86_64.
use std::os::unix::process::CommandExt;
fn main() {
    let _error = std::process::Command::new(env!("RV_QA_QEMU_ARM"))
        .arg(env!("RV_QA_ARM_HOST_QEMU_X86"))
        .args(std::env::args_os().skip(1)).exec();
    std::process::exit(126);
}
