// QA-only x86 wrapper: run the actual ARM Linux qemu-x86_64, using qemu-aarch64
// on the x86 kernel. Not linked into the Rust Smart service binary.
#[cfg(unix)]
use std::{os::unix::process::CommandExt,path::Path,process::Command};
fn main() {
    let mut args=std::env::args_os().skip(1);
    let Some(guest)=args.next() else { std::process::exit(2) };
    let p=Path::new(&guest);
    if args.next().is_some() || !matches!(p.file_name().and_then(std::ffi::OsStr::to_str),Some("pat-policy"|"write-policy")) ||
        p.canonicalize().ok().as_deref()!=Some(p) { std::process::exit(2); }
    let _=Command::new(env!("RV_QA_OUTER"))
        .arg(env!("RV_QA_ARM_EMULATOR")).arg(p).env_clear().exec();
    std::process::exit(2);
}
