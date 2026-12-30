# Native browser issues and discussions

The paired Rust owner service dispatches the repository's Issues and Discussions forms to the native browser under its existing publication gate. Issues support creation, comments, edits, closing and reopening. Discussions support category creation, topics, nested replies, edits, Q&A answer selection, reply locking, hiding a topic or reply, and a moderation audit. The interface uses the existing Russian and English locale preference.

| Action | Required access |
|---|---|
| Read, search, comment on an open issue, reply to an unlocked discussion | Repository viewer or higher |
| Open, close or reopen an issue, start a discussion | Owner or writer with a contributor grant |
| Edit an issue or comment, edit a visible topic or reply | Author with repository access or owner. Editing a locked discussion requires the owner. |
| Accept or clear a visible reply as an answer | Author or owner of an unlocked Q&A topic |
| Create a category, lock or unlock replies, hide content, read the moderation audit | Owner |

The browser uses exact repository-scoped POST actions and validates the session, CSRF token and grant inside the write transaction. The live repository profile enables the same forms for enrolled members. Peers registered for read-only access retain their read-only routes. Comments and replies redirect to their own anchors, including when a later page is required. Editing uses a version derived from the current text so submitting an older form cannot silently replace an intervening edit.

Changes use the existing schema-6 tables, record limits and ordinary SQLite rollback journal. Issue transitions and discussion actions publish the existing event kinds in the same transaction, including any eligible Wake jobs. Hiding an accepted answer clears the selection in that transaction. Edits update the existing text and timestamps. Schema 6 has no edit event kind.

The browser and owner service binaries should be released together because both use the same route catalogue. Deploy them through the ordinary verified stop and start procedure. The update needs no database migration. A rollback to a compatible binary pair uses the current stopped database so grants, revocations and collaboration records survive. For a backup rehearsal, use an isolated copy of the stopped paired volumes and keep the active authorization database and its custody records together.

The production changes are in the Rust HTTP, UI and SQLite host layers already used for session and repository authorization. The private form pipeline reuses the enrolled native database and browser process. The test scripts use Python to drive the synthetic server and inspect its offline database.

## Verification

`scripts/verify-native-collaboration.py IP` runs the browser forms through the paired edge and owner service against a fresh synthetic Issues and Discussions fixture. Supply the disposable owner password on standard input. Run the same command with `--reopen` after a verified restart to check persisted records. Run `scripts/verify-native-collaboration.py --stored PATH_TO_AUTH_SQLITE3` on the stopped fixture for event order, actor and entity scope, answer clearance, and SQLite integrity.

The test covers a viewer, a contributor and an owner, including a revoked viewer, a foreign repository route, cross-origin and invalid CSRF requests, stale edits, and state-specific write refusals. It checks localized controls, escaped Markdown, nested reply links, moderation and surviving data after restart.

Use `IP --member SLUG` for a fresh enrolled repository created by the native lifecycle workflow. Use `IP --member-reopen SLUG` on the next epoch to verify persistence. The member test exercises repository isolation, including a contributor who can submit member forms and has no access to the anchor.
