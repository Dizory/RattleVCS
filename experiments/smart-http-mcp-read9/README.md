# Native MCP: nine read tools, local fixture

Incremental source-only experiment on top of
[the public native REST/read assembly](../native-agent-read/).
Most branch, object and visibility code is reused unchanged from that
assembly and detached public Forge .29. This is not a deployment or
an operator package. Do not point it at live data, project mounts,
real credentials or an upstream agent.

An explicitly separate synthetic /repos/alpha/mcp-read-v2 route tests
MCP Streamable HTTP revision 2025-11-25. The suffix names the fixture's
profile; it is not a protocol revision. This JSON subset implements
initialize, initialized notification, ping, discovery and calls. There
is no SSE stream or session identifier. The existing .29 /mcp and its
wider catalogue and app behavior are not substituted.

| Read scope | Operations |
|---|---|
| repo.read | repo_info, repo_branches, repo_browse |
| issue.read | issue_list, issue_get |
| pr.read | pr_list, pr_get |
| discussion.read | discussion_list, discussion_get |

Scopes are independent. Nine native reads are projected from a
reference account that discovered thirteen tools. A write-only grant
does not discover native reads or enable native writes. A Forge API
credential or Git PAT is not a Forge MCP bearer. No command execution,
agent/wake action, provider, mutation, or fallback is implemented.

Required reads use Rattle, SQLite read-only and existing OpenSSL
interfaces. Typed graph/data and scope, audience, issuer, expiry,
repo and revocation are checked; late verification reduces stale
disclosure but is not an atomic joint SQLite/filesystem/network
transaction. Ordinary loose objects, bounded preview and pinned
published branches only, not packed-object browse or arbitrary OIDs.

## Reproduce locally

Use the existing public REST experiment's verified Rattle distro and
archive (RATTLE_HOME, RV_RATTLE_ARCHIVE), SQLite 3.46.1+ and OpenSSL 3.
For QA only, use official Python MCP SDK 1.29.0, stock Git and local
NGINX. Use detached exact public Forge .29 source tree
3c1142759fdb72b24eb1f17cc5230df10b5941af, and a new path outside the source
checkout. No package download is performed by these scripts.

    scripts/build.sh /abs/detached-public-029 /abs/fresh-output
    scripts/verify.sh /abs/detached-public-029 /abs/fresh-output /abs/nginx
    scripts/verify.sh /abs/detached-public-029 /abs/fresh-output /abs/nginx /abs/qemu-x86_64

Read EVIDENCE.md on the exact local comparison and the distinct prior
synthetic RO-bind test. Neither verifies a phone, deployment or all
existing .29 operations. [Русская версия](README.ru.md).

The separate original read-only-bind experiment had a database descriptor-lifetime defect. Its receipts describe historical synthetic tests, not a concurrency or deployment guarantee. A subsequent, separate no-data-FD fence passed read-snapshot/competing-writer checks in both native and emulated fixtures. Neither bind implementation is shipped here. Do not use either set of receipts to attach this experimental copied-fixture service to a production database.
