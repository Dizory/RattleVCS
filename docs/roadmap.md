# Roadmap

The public tree is the home of normal development. Changes go through feature
branches and reviewed pull requests against `main`. Private deployment data
and image recipes tied to a particular operator stay out of this repository.

## Rattle first, Rust for the remaining server

Today, the native Rattle programs handle the Git object and pack engine; the
production HTTP service, account and repository orchestration, and web UI
still use Python. This is a hybrid stack, not a Python-free release.

1. Keep Git object/pack work in the native Rattle code where it can be built
   and checked with the pinned toolchain.
2. Replace the remaining Python service in independently testable slices.
   Implement domain behavior in Rattle where verified; put host capabilities
   that Rattle cannot provide into the Rust service. Preserve Git/HTTP/LFS/MCP
   contracts and existing repository contents, account grants, revocations,
   receipts and backup/restore behavior. Do not introduce a fresh data store
   just to switch implementations.
3. Require stock-Git interoperability, access-control and recovery tests,
   and actual ARM64 deployment qualification before retiring the replaced
   Python path. A QEMU, source-only or browser pass is useful evidence, not a
   physical ARM result. Retire Python only after the Rust path meets those
   gates on supported deployments.

Continue English/Russian UI coverage, bounded large-repository work, and
keep evaluation results separate from claims about shipped behavior.
An experiment or CLI help output is not a released feature, and enabling MCP
does not authorize model execution or sharing repository content.
