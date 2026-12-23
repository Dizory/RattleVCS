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
