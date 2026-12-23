# Issue and pull-request writes in Rattle: isolated REST fixture

This source-only experiment implements six HTTP commands in Rattle (using SQLite and OpenSSL via FFI). An explicitly enrolled disposable loopback fixture, not a service to expose or a production migration. It never runs Git, repository code or an AI provider. The stock Git executable, Python client and Forge .29 reference are test-side only.

| Scope | Commands |
|-------|----------|
| issue.write | issue_create, issue_comment, issue_close, issue_reopen |
| pr.write | pr_comment, pr_close |

Every mutation checks the bearer audience, repository registration, current scope and live grant, rechecks authorization under the write transaction, and commits the record, minimal event and eligible local wake rows together. A full queue rolls back the mutation. This subset intentionally refuses unsupported causal leases and mentions. It does not open/approve/merge a PR, push refs, send webhooks, provide MCP write endpoints, run jobs, or replace browser authentication. Errors and supported responses are compared against an authentic detached public Forge .29 fixture. Do not provide existing data, mounts, user credentials or real repository paths.

**Offline build:** x86-64 Linux, system SQLite 3.46.1+ and OpenSSL 3 development files, pinned Rattle toolchain. Use the public native-agent-read experiment to build the reference guests for the exact detached public .29 tree 3c1142759fdb72b24eb1f17cc5230df10b5941af; its stock Git fixture and generic references are required. Use a new absolute output filename.

    RATTLE_HOME=/path/to/verified-toolchain ./build-fixture.sh /absolute/fresh/issue-pr-write
    python3 -B qa_http.py /abs/public-029 --guests /abs/verified-reference-guests /absolute/fresh/issue-pr-write
    python3 -B qa_http.py /abs/public-029 --guests /abs/verified-reference-guests /absolute/fresh/issue-pr-write --emulator /abs/qemu-x86_64

The public comparison uses only disposable test identities and synthetic local examples. Positive writes, wrong audience/tenant/scope, closed records, revocation while a request is incomplete, events/wake, and unchanged Git refs are tested. The exact public Rattle compiler is pinned in the script. The ELF is linked with `--unproved`: operational testing is not a formal proof. No physical ARM64 result is claimed by this experiment. [Русский](README.ru.md)
