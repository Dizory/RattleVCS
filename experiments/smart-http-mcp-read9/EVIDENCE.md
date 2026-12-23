# Nine-read interoperability: exact generic public .29

Rebuilt offline from the checked Rattle source closure. The independent
historical oracle was the detached public Forge 0.29 tree
3c1142759fdb72b24eb1f17cc5230df10b5941af, not a private packaged release
or existing service. NGINX served local TLS. Tests ran both natively on
AMD64 and under explicit AMD64 Linux-user QEMU. The Rust Git tests in
neighboring experiments do not imply a physical ARM64 run for this MCP
endpoint.

Both runs matched 61 HTTP parity cases in the chosen profile and checked
nine additional subset/isolation conditions. The official MCP SDK 1.29.0
initialized, discovered and called all nine read tools; they matched the
projected reference tool schemas and structured results. The test account
could discover 13 reference tools, not nine. Separate scopes exposed
exactly 3 repo / 2 issue / 2 PR / 2 discussion tools. A write-only MCP
credential discovered zero native tools. Write tools and the old MCP URL
were not supplied by the candidate. This is not full MCP parity.

Stock Git seeded real multi-parent history, packed refs with a loose
shadow, branch pins and file contents. The reference created genuine
Issue, PR/FF receipt and Discussions state. The fixture checked five
prepared-read races: changed branch tip, hidden reply, hidden topic,
revoked credential and changed issuer. It proved read-only SQLite bytes
were unchanged during the read phase. Host/API identities, state and
credentials were disposable; no real service or external agent was used.

## Historical observations from a separate synthetic RO-bind lab

SYNTHETIC-RO-CUTOVER-RECEIPTS.json references the independent internal
lab without importing its configuration or state. In that lab, a kernel
read-only bind observed the same synthetic writer inodes under dropped
runtime capabilities. The old MCP route continued to serve its full
catalogue and a genuine reference write; two isolated experimental
reader scopes were tested. Exact opt-in was turned off/on/off under the
same synthetic TLS identity. Stale pins, tenant isolation, revocation,
rollback persistence and no fallback on native failure were observed.
That lab ran natively and under x86-64 QEMU and was not a production or
physical ARM64 run. Those results do not change the marker-based
one-shot fixture shipped here.

**Unresolved, not deployable.** A later review identified an application
file-descriptor lifetime issue affecting SQLite native locking in that
separate marker-free bind design. The passing trials above are historical
observations, not evidence of correct shared database concurrency. Do
not turn the receipts into a deployment recipe or opt in on a production
database. A correction and separate independent shared-read/write
revalidation are required. This does not change the scope or test results
of the independent disposable copied-fixture MCP implementation above.

A distinct corrected Rattle fence (not shipped in this public source) was later independently tested on a shared synthetic database inode: a normal writer could reserve a transaction but could not commit before the held read snapshot closed, and could commit afterward. Both native and QEMU trials passed. This updates the follow-up status, not the original historical results or the scope of this fixture.
