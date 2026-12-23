// Offline AMD64 QA shim only. Runs actual ARM64 qemu-x86_64 under a
// pinned x86 qemu-aarch64. No request paths, shell or runtime linkage.
use std::{os::unix::process::CommandExt,path::Path,process::Command};
fn main() {
    let mut args=std::env::args_os().skip(1);
    let Some(raw)=args.next() else {std::process::exit(2)};
    let path=Path::new(&raw);
    let Ok(target)=path.canonicalize() else {std::process::exit(2)};
    let kind=target.file_name().and_then(std::ffi::OsStr::to_str);
    let alias=path.strip_prefix("/proc/self/fd").ok().is_some_and(|p|{
        p.to_str().is_some_and(|s|!s.is_empty()&&s.len()<=6&&s.bytes().all(|x|x.is_ascii_digit()))
    });
    if args.next().is_some()||
        !(path==target&&matches!(kind,Some("pat-policy"|"write-policy"))
            || alias&&matches!(kind,Some("rv-core"|"branch-policy"))){std::process::exit(2);}
    let _=Command::new(env!("RV_QA_OUTER")).arg(env!("RV_QA_ARM_EMULATOR")).arg(path).env_clear().exec();
    std::process::exit(2);
}
