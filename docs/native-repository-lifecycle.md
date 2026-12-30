# Private repositories in the native Docker Application

An owner can create a private repository from the repository catalogue. Names contain 1–63 lowercase ASCII letters, digits or hyphens and must start and end with a letter or digit. The live paired application admits up to 32 repositories including the original anchor. Its catalogue shows 12 results per page after repository permissions and filters are applied. Each new repository starts with an empty `main` and has its own access settings and Git tokens. The clone and push instructions are on the code page.

At capacity, creation returns HTTP 409 before a new registration is written. Existing repositories and their Git and LFS lanes remain available. Archived repositories still count toward the limit. The older eight-member enrollment and MCP profiles retain their previous limits and trust rules.

The live profile reuses the same owner, browser and anchor workers for the larger catalogue. Git object and pack limits, the shared data and entry budgets for the stopped-state census, and startup and shutdown deadlines continue to apply. Those bounds depend on repository contents and storage performance. The repository count alone cannot guarantee verified replacement for every combination of data sizes.

`scripts/verify-native-capacity.py` checks the live profile on an isolated native pair by creating 32 repositories, verifying the capacity response, pushing with stock Git, and checking LFS and permission-filtered pagination. Repeat with `--reopen` after a verified replacement. The `--legacy` fixture checks the original single-anchor profile in a separate disposable instance.

Open **Git tokens** in the account menu and choose the repository. A viewer can issue a read token. A contributor can issue a write token while they hold the contributor grant. Owners manage a member's access in its settings. Each token belongs to one user and one repository. A grant change and a token revocation take effect under the same publication gate used by Git.

After the first push, users with write access can create a branch from another branch in the code menu. The browser resolves the selected source to a commit and the owner checks it again under the Git publication gate. An existing destination or a source that changed during submission returns a conflict. The created branch is visible to stock Git and persists in the ordinary ref journal.

An owner can fork a selected branch after creating an empty destination repository. Open **Fork** on the source code page and select the source branch and the empty destination. RattleVCS transfers the reachable commits, trees and blobs into the destination's `main` and records the source registration in the same ref receipt. The destination shows the source link to users who can read both repositories. The fork starts with the destination's own access settings and tokens. Other refs, LFS object payloads and collaboration data stay in their source repositories.

**Use as template** initializes a new private repository from a selected source commit. Create an empty destination, open **Use as template** on the source Code page and select the branch and destination. The form pins the selected commit. RattleVCS copies its exact Git tree and publishes one new root commit on `main`. The destination has its own access settings and does not have a fork relationship. LFS pointer files are part of the tree and LFS payloads stay in the source.

**Sync fork** checks the selected upstream branch and the fork's current `main` by their exact commit IDs. It requires read access upstream, write access to the fork, and a fast-forward. Diverged branches can be reconciled in a local Git checkout.

**Open upstream PR** requires write access to both repositories and an upstream with native PR creation enabled. The confirmation shows both selected commits and the audience for the transfer. It publishes a receiving branch in the upstream repository, then opens the ordinary pull request form with the same two pins. A successful transfer leaves a readable receiving branch in the upstream even if you leave the PR form. Repeating the same confirmed transfer opens the existing comparison. The PR displays the originating fork link to readers who have access to that fork. Merge availability follows the upstream repository's existing review, branch and merge rules.

## Browser file editor

Users with write access can create files from the repository's Code view. On a supported text file, **Edit file** and **Delete file** open forms for that branch and path. Paths are relative to the repository root and can contain spaces. A newly created repository can receive its first `main` commit through **Create file**. The editor supports UTF-8 files up to 8 KiB and preserves an existing file's executable bit and consistent CRLF line endings. Larger or non-text files can be changed through Git.

**Save draft** keeps the path, contents, commit message and base commit private to the account, including after signing out or restarting the application. **Discard draft** removes the saved entry. If the branch moves, the editor shows the current file alongside the draft. Review both and choose **Use current commit** before publishing. Committing always checks the user's current write grant, the pinned branch tip and direct-write branch rules before publishing the new Git object and ref receipt. For protected branches, commit on a branch that allows direct writes and open a pull request where available.

## Archive and restore

An owner can archive a repository from **Settings**. Its code, Git history, LFS objects, collaboration records and published files remain available to authorized readers. Git pushes, LFS uploads and repository changes through the browser, REST, CLI and MCP pause. Individual notification settings, access administration, credential revocation and disabling webhooks remain available. A repository can still provide source content for a fork or template. An archived destination must be restored before it can receive files.

**Restore repository** re-enables writes under the current permissions and branch rules. The archive status persists in the enrolled workspace store across a verified stop and restart.

## Storage and handoff

The paired stores and the existing schema 6 authentication database keep their formats. New repositories live only on the active Forge volume. The browser, holding the owner's publication gate, writes a recoverable filesystem intent, creates the empty tree and records the database and physical registration. It publishes the member's complete, empty Git journal through a no-replace rename on the control volume. The pinned owner retires its previous epoch, verifies the exact new membership and admits it in the next epoch. Requests arriving during that brief handoff wait for the next owner. The next verified Docker stop includes every registered member, their receipt histories and their LFS data in the stopped-state proof.

This slice reuses the native Git implementation and its existing object and branch validation. The new host coordination runs in Rust because it uses the existing descriptor passing, Linux capacity checks, leases and SQLite transactions in the Rust owner and browser. Machine and PR publication permissions remain tied to their separately enrolled anchor grants. The older detached full-anchor inspection command still accepts the original single-repository scope.

## Backup and recovery

Take a coordinated backup after a verified Docker handoff. Preserve the active Forge, control registry, journal, LFS stores and enrollment, sealed trust inputs and shutdown receipt together. A stopped receipt binds file identities. A copy with new inodes must pass the installation's operator enrollment and inspection process before serving requests. Restoring an older authorization database by itself can resurrect revoked access.

An interrupted create leaves the application stopped for inspection if the outcome cannot be proved. After excluding all writers and backing up the exact stopped stores, run the following as the application service user in the same fixed mount layout. Use the existing sealed browser trust as the working directory. Credentials are unnecessary.

```sh
cd /srv/rattlevcs/browser-trust
rv-browser --recover-application-repositories sandbox forge.example.org
rv-enroll inspect-stop-state-application sandbox
```

Use the installation's enrolled slug and authority. The recovery command rolls back an unpublished, independently witnessed empty tree, or completes a committed member's physical registration and empty journal. It refuses incompatible evidence. The second command produces a stopped-state digest for operator review. It acquires both Forge and LFS leases and only reads the stores. A matching reviewed handoff must be restored through the operator's procedure before returning the application to service. The `ready` receipt is neither generated nor overwritten by these two commands.

## Verification

The synthetic Docker check creates a member over HTTP, rejects invalid and cross-origin forms, exercises viewer grants and revocation, transfers commits through stock Git, checks the browser branch, fork and template, and exercises web commits and persistent drafts. It also checks archive behavior across Git, LFS, browser, REST and MCP. It runs `git fsck --strict` and clones again after a verified stop and replacement. Run the Docker fixture with `scripts/test-docker-native.sh` and a locally built native image. The test uses disposable stores and an isolated network. `scripts/verify-native-repository-lifecycle.py` is its browser and Git client.

A stopped-store rehearsal on disposable mounted volumes reconstructed an interrupted member journal. Recovery refused a staged binding with unrelated contents, completed the same registration from its exact partial binding, and passed the full application stopped-state inspection.
