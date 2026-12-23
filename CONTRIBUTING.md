# Contributing

Code, protocol fixtures, tests, translations, accessibility work and documentation are welcome. English or Russian is fine. Contributor rules apply equally to maintainers, individuals and agent-assisted changes.

1. [Open a small issue](https://github.com/Dizory/RattleVCS/issues) or start a [Discussion](https://github.com/Dizory/RattleVCS/discussions) before a broad proposal. Open a small issue for user-facing changes. Describe one concrete workflow and what should happen. For bug reports give your version, OS/architecture, commands with fake values, expected result and actual result.
2. Branch from current `main`. Keep each pull request about one reviewable change. Start from source; do not submit unpacked release archives, private databases, credentials, cloud IDs or generated guest binaries.
3. Add a passing example and a negative/regression test. For Git changes include a disposable stock-client round trip, including the relevant ref and `git fsck --strict`. For storage changes describe stop/backup/restore behavior and a rehearsal using copies. For authorization changes exercise at least two repositories and a revoked identity. For UI provide desktop and narrow-screen screenshots with synthetic content.
4. Run the source check and document which tests ran, skipped, or need target hardware. Name the commit you tested. A successful smoke test is not an ARM deployment or a proof of correctness.
5. Explain compatibility, migration, limits and third-party provenance. Keep translating UI text separate from Git/MCP identifiers, serialized event kinds and wire protocol errors. Do not paste secrets or private customer material into issues, tests, builds or agent prompts.
6. Protected `main` takes pull requests, blocks force-pushes/deletion and requires conversations to be resolved. A maintainer reviews before merge. Address feedback in the same PR. Do not merge a change because an agent self-approved it. Destructive schema or permission changes require a specific rollback plan that does not resurrect revoked access.

The project accepts changes to code you wrote or have permission to contribute under the applicable published licenses. Preserve notices for external code and assets. If provenance or licensing is unclear, ask before adding the material.

Unless separately identified and accepted with its upstream notices, submit original project contributions under the [MIT License](LICENSE).

## Production implementation and replacement gates

Follow [ADR-0001: Rattle first, Rust where required](docs/ADR-0001.md).
Use Rattle for new production logic when the required features and deployment
targets are supported. Use Rust where Rattle cannot yet meet a concrete
capability or operational requirement, and explain that boundary in the PR.
Do not add new production business logic in Python. The current Python
service is still used in production and must be kept secure and compatible
until each replacement is qualified. See the [runtime migration plan](docs/runtime-migration.md)
for the remaining acceptance gates; it is not a list of released features.

A replacement PR should inventory the behavior it is taking over and supply
passing, failure and recovery checks for the affected surfaces. Before calling
a release Python-free, CI must show that:

- Per-repository permissions, machine scopes, session and token rotation and
  revocation match the current behavior; users cannot recover revoked access.
- SQLite and ref publication, journaling, backups and interrupted operations
  leave a coherent recoverable state. Upgrade and rollback preserve the same
  authorized data and cannot reopen an old ACL database by itself.
- Stock Git, LFS, MCP/REST and the browser UI pass end-to-end against the
  packaged replacement, including the existing wire contract. The server
  starts and these tests pass without a Python runtime installed.
- A native ARM64 Rust server launches the existing Rattle guests over QEMU
  when required, and the replacement/rollback gate passes on the supported
  physical ARM64 target. A desktop smoke test, QEMU-only result, or successful
  source compile does not satisfy that gate.
