# Native Forge API and CLI

The paired owner profile with the API writer enabled also serves scoped REST reads. An instance owner issues separate API and MCP keys from the repository service credentials page. The native worker checks the repository, audience, required scope, expiry and current issuer authority on each call.

| Action | Credential |
|---|---|
| Read repository metadata, branches, files, history or search | Forge API with repo.read |
| List and read discussions | Forge API with discussion.read |
| List and read issues or pull requests | Forge API with issue.read or pr.read |
| Create, comment on, close or reopen issues | Forge API with issue.write |
| Comment on, review or close pull requests | Forge API with pr.write |
| Open a pull request with both reviewed branch tips | Forge API or Forge MCP with pr.write and the operator's PR opening grant |
| Poll new repository events | Forge API with wake.consume and explicit event polling approval at issuance |

Use the installed native client with a scoped bearer on standard input. Supply the public HTTPS origin with its DNS name and the repository slug with each command.

~~~sh
rv forge https://forge.example.org shop repo < repo-read.key
rv forge https://forge.example.org shop branches < repo-read.key
rv forge https://forge.example.org shop open-issue "Inspect bore finish" < issue-write.key
rv forge https://forge.example.org shop issue 7 < issue-read.key
rv forge https://forge.example.org shop comment-issue 7 "Bore finished." < issue-write.key
rv forge https://forge.example.org shop close-issue 7 < issue-write.key
rv forge https://forge.example.org shop reopen-issue 7 < issue-write.key
rv forge https://forge.example.org shop review-comment 12 "Verified dimensions." < pr-write-api.key
rv forge https://forge.example.org shop events 18 < event-feed.key
~~~

`rv forge --help` lists the remaining arguments, including pinned branch search and PR creation. The client uses OpenSSL with hostname verification and the system CA store. For an explicitly trusted private CA, use `--ca FILE`. It returns JSON on standard output and exits with an error on an unsuccessful request. Requests are sent to one origin without following redirects.

The REST base is `/repos/SLUG/api/v1`. Its GET returns repository identity. Send a JSON object with POST to `repo_branches`, `repo_browse`, `repo_search`, `discussion_list`, `discussion_get`, `issue_list`, `issue_get`, `pr_list` or `pr_get`. The reader uses the same arguments and limits as the corresponding MCP tools. The existing MCP URL is `/repos/SLUG/mcp`.

## Issue and pull request writes

POST `issue_create` with `title` and `body`, `issue_comment` with `number` and `body`, or `issue_close` and `issue_reopen` with `number`. Close and reopen return the issue with its committed state. Comment receipts include the repository slug, the reply number, and the parent `issue_number` or `pr_number`. `pr_comment` and `pr_close` use the separate pr.write scope.

POST `pr_open` with `source`, `expected_source`, `target`, `expected_target`, `title`, and `body`. Both expected tips are full lowercase Git SHA-1 object identifiers. The server verifies both refs under the owner's publication gate. Moving a selected ref or opening a duplicate pull request returns HTTP 409. `rv forge open-pull SOURCE SOURCE_OID TARGET TARGET_OID TITLE [BODY]` sends an API credential to this endpoint and an MCP credential to the existing MCP action.

POST `pr_review` with `number`, `expected_source`, `expected_target`, `seen`, `verdict`, and `body`. Use the latest `comment_count` from `pr_get` for `seen`. The current pair must match both live refs and the pull request's review revision. A known revision may also be sent as `expected_revision`, with 0 for the opening pair. Use `rv forge review-pull NUMBER SOURCE_OID TARGET_OID SEEN VERDICT [BODY]`. The verdict is `comment`, `approve`, `changes`, or `withdraw`. The receipt gives the reply number, pull request number, revision, pins, and recorded verdict. Agent decisions appear in the review conversation. Branch protection still requires its configured human approvals.

A malformed request returns HTTP 400, an invalid or revoked credential returns 401, and a valid writer outside the operation's permitted scope or an archived repository returns 403. A state conflict returns 409. The CLI checks successful write receipts before printing them. After an interrupted response, read the object with an appropriately scoped credential to check whether the write reached the server.

## Event polling

While issuing a Forge API credential with wake.consume, the owner can approve event polling for that key. The feed starts from events recorded after approval and binds the grant to the credential's generation. Rotate or revoke the credential to end access. Issue a new approved key to resume polling under a new generation.

Send GET to `/repos/SLUG/api/v1/events`, with optional `?after=CURSOR`. Pass the last `next_after` in the next request. Responses contain up to 50 entries with an event ID, event kind, entity and Unix creation time. Use an appropriately scoped reader to retrieve the entity. Event polling does not create Wake jobs or require a live subscription during verified stop.

## Verification

`scripts/verify-native-integrations.py IP PATH_TO_RV STATE_PATH` runs in the isolated paired fixture using the built CLI. Pass the disposable owner password on standard input. Repeat with `--reopen` after a clean restart. The script tests the HTTPS client, credentials and their audiences, scoped REST reading and writing, MCP discovery and PR opening, a review comment, cursor resumption and revocation.

`scripts/verify-native-forge-pulls.py PATH_TO_RV` verifies REST and CLI pull request writes, pinned review decisions, the human review requirement, archived repository rejection, and revocation on the fixture's loopback ingress. Pass the disposable owner password on standard input. Supply `--state FILE` on the first run and add `--reopen` after a clean restart to verify the recorded review and branch rule.
