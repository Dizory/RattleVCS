# RattleVCS

[Русский](README.ru.md) · [Architecture & limits](docs/architecture.md) · [Contribute](CONTRIBUTING.md) · [Security](SECURITY.md)

### Native 0.30 development

The native server and `rv` CLI live in [rust/](rust/). The
[0.30.0-rc.1 notes](release/0.30.0/README.md) describe the published snapshot.
Changes on this development branch are separate from that release.
See the [physical ARM64 test report (Russian)](docs/arm64-030.ru.md)
and [machine-readable results](docs/arm64-030.json) for the scope of each run.

The [development Forge guide (Russian)](docs/forge-team.ru.md) covers the
private repository catalogue, forks, boards, notifications, workflows and
delivery of versioned snapshots. See also [Git limits](docs/native-ordinary-git.md),
[repository administration](docs/native-repository-lifecycle.md),
[teams](docs/native-organizations.md) and [REST, MCP and CLI](docs/native-forge-clients.md).

On the primary repository, sign in and open **Code search** to find literal,
case-sensitive text or paths in a branch. Narrow the search with a folder.
Content hits link to the matching line in the file preview (through line
4096). Links carry the branch tip. A changed branch returns HTTP 409 so you
can rerun the search against the new commit. The search term stays out of
the URL. Binary data and LFS payloads are excluded from text search.

Open a commit in the primary repository's branch history to compare it with
its first parent. Choose a file to see the changed lines, turn on line
wrapping or follow the first added line to the source at that revision.

Select **Unified** or **Split** above a text diff. The browser remembers
this choice across commits, file versions, branch comparisons and PRs.
Split view puts the previous version on the left and the new version on
the right. Highlights within a line help identify small edits. Use the
arrows beside a hunk to jump between changes and **Unchanged lines** to
expand nearby context. On wide screens, the button beside the filename
toggles the file list. If the two columns exceed the preview size limit,
the file opens in unified view with the same line links.

Open **File history** from a file or its diff to see changes to that exact
path in the 20 most recent first-parent commits. Choose a subject to open
the corresponding patch or **View file** to read that version. If the branch
moves, reopen the history to get current links.

Select **Compare branches** from **Code** or **Pull requests** in the primary
repository. **Since the split** shows the head branch's changes from the
common ancestor (`base...head`). **Branch tips** compares the current trees
directly (`base..head`), even if there is no unique common ancestor. Swap the
branches to reverse the comparison. The page lists up to 20 head-only
commits and 256 changed files. A permalink checks both tips and returns
HTTP 409 if either branch has moved or disappeared.

On the full native profile with PR creation enabled, owners and writers with
a contributor grant can choose **New pull request** on a comparison. The head
must have a commit outside the base and a unique merge base. The form pins
both revisions. If a branch moves before submission, review the updated diff
and submit again. The page keeps the draft text even if comparison is no
longer possible. An existing open request for that pair takes you to its
card. Creating a request leaves both branches unchanged.

In the primary repository, **Conversation** shows the description, state
and replies. **Commits** lists up to 20 commits unique to the selected
head. **Changed files** lists up to 256 files and previews the selected
patch. Copy the file link from the address bar. Changing the language
keeps that file selected.

In **All changes**, mark a file **Viewed** to count it toward your
progress. The adjacent arrow jumps to the next unviewed file and wraps
to the start of the list. Select **Viewed** again to clear the mark.
These are personal bookmarks for one version of a PR. This browser
keeps the eight most recently marked versions in a cookie, separately
keyed by account. They do not affect approval, comments or merging.

Select an added or deleted line number to discuss a change. Each side
has its own replies. A blue dot marks an open conversation and a green
check marks a resolved one. The number beside a filename counts messages
on its lines. Select a reply number to read the full text in
**Conversation**. The link at the
start of the comment goes back to the original line. After closure or
merge, the thread stays readable while the reviewed patch is available.

The line link is part of the comment text in Markdown. The form shows
the remaining character and byte limits after accounting for the link.
Each general comment, line reply and explicit status change uses one of
the 128 entries available per pull request.

#### Resolving line conversations

In **Conversation**, expand the summary to see how many conversations are
open in each revision. **Go to first open conversation** takes you to the
line. In **Changed files**, expand the count above the patch for a preview
of each thread. **Unresolved only** hides resolved conversations. The
arrow skips them and jumps to the next open thread across files in this
revision.

The person who started the thread and contributors with write access can
choose **Resolve conversation** or **Reopen conversation** on an open PR.
Replying to a resolved thread reopens it. All participants see the same
state, including after a server restart. Each thread stays on its original
revision, file and side of the diff. Open conversations do not block merging.

#### Requesting and submitting a review

To add the first reviewer, the owner can open **Access** from the account
menu and create a **New user** with the **Read** role. In the repository's
**Settings**, select that user, choose **Viewer** and click **Save access**.
The account alone grants no repository access. Changing an account role
signs the user out and revokes their personal tokens.

On an open PR, a writer can choose **Request review** in **Conversation**
and select another repository member. The recipient sees up to five
requests on the home page after signing in. **View all** opens the same
queue as **Reviews** → **Awaiting my review** in the PR list. Requests
stay inside Forge and survive new pushes until the recipient submits a
review or declines it. Writers can cancel a pending request or ask for
another pass.

Choose **Review changes** in **Conversation**, **Commits** or the full
**Changed files** comparison. You can comment, approve or request changes.
PR authors can only comment on their own work. Sending a comment leaves
an earlier decision in place. To remove your decision from the summary,
choose **Withdraw my decision**. The conversation keeps the original review.

A decision applies only to the exact pair of commits you reviewed. A push
to either branch starts a fresh summary. If you have an outdated form,
copy your draft from the response and check the new version before trying
again. Reviews are advisory and merging requires separate confirmation.
Each review, withdrawal, request, decline or cancellation uses one of the
128 entries in the shared conversation.

#### Reviewing a new push

When either branch advances in the ordinary native repository, choose
**Review updates** on the open PR. The PR number and discussion stay the
same. Each published branch update has a version, even if a single push
added several commits. The menu shows which branch changed and its new
commit. Choose **At opening** to return to the initial comparison.

In **Changed files**, switch between **All changes** for that version and
**This update** for just the files changed by that push on that branch.
Use **All changes** to comment. Line links keep the version, file and side
they were written against. The original `/files` and `/commits` links
continue to show the opening comparison. The same links under
`/revisions/2` show version 2. Its `/updates` view is read-only.

If you have already reviewed this PR, open its latest version and select
**Since my last review**. This combines multiple pushes into a single diff
for each changed branch. Switch between **Source branch** and **Target
branch** to check them separately. Send the link to a teammate with access
to share the same versions. Use **All changes** to submit a new review.

To compare any two versions, open one of them, expand the version menu
and select **Compare** beside the other. The diff runs from older to newer.
In the conversation, **Changes since this review** jumps from a teammate's
earlier review to the latest version.

After a merge, the last version stays fixed even if the branches move
again. The target can prove both revisions. The history walk covers up
to 512 distinct commits across both branches. The page explains when a
revision is unavailable or the preview exceeds a limit.

#### Merging branches

Compare the source branch with the target in the primary repository. When
both branches have new commits, the comparison and PR form show whether the
changes can be merged automatically. On the PR, review both tips and the
merge base. Owners and writers with a contributor grant can confirm a merge.

- **Update the source first.** If the branches have diverged and the merge
  is clean, choose **Update branch** and review the incoming changes. Select
  **Confirm update** to merge the target into the source. The target stays
  at its current commit and the PR stays open. The new version has its own
  review summary. Use **Confirm merge** separately when ready.
- **Merge directly.** If the merge is clean, choose **Create merge commit**.
  Edit the subject and optional description, then choose **Confirm merge**.
  The target receives a two-parent commit. Its first parent is the previous
  target and its second parent is the reviewed source. The result page
  shows the message and the changes relative to the first parent.
- **Fast-forward.** Choose **Merge changes**, check the target and choose
  **Confirm merge** to advance the target directly to the reviewed source.
- **Text conflicts.** Choose **Resolve conflicts**. For each block, keep the
  source, the target, both (source first), or enter your own text. An empty
  manual edit deletes the block. Mark each file as resolved and choose
  **Review result**. Check each complete file or return to edit it.

**Save to …** creates a commit on the source branch. Its first parent is the
previous source tip and its second parent is the target tip. The PR stays
open. Follow the link on the PR to review the resolution commit. The original
review tabs and inline comments retain their pinned revisions. Confirm the
merge separately on the same PR to advance the target.

The editor handles up to 8 UTF-8 files and 24 conflict blocks. File contents
including both alternatives are limited to 20 KiB, and the selected blocks
including manual edits to 8 KiB in total. If line alignment is ambiguous,
a single block can cover the entire file. Expand **Resolve conflicts locally**
for Git commands when binary files, modify/delete conflicts, complex renames,
custom merge rules or size limits prevent editing in the browser.

Repeating a confirmed operation opens its result. If a branch moves before
saving, the server refuses a stale draft (HTTP 409). Copy your edits from
the page, return to the same PR and choose **Review updates**. This also
works after pushing a local resolution. Only the current pair can be
confirmed. If the publication history cannot prove the changes, compare
the current heads and open a new PR after closing the old one.

The ordinary Dokploy Docker profile enables browser merge commits where
the existing merge grants are live. See the [startup and compatibility
notes](rust/owner/DEPLOY-PAIRED.ru.md). MCP and the Large profile retain
their fast-forward restriction.

Anyone with access to the repository can comment on an open request while
no merge is in progress or blocked. The browser takes you to the new reply.
Submitting the same form twice links to the original reply. Each thread
accepts up to 128 comments. Owners and writers with a contributor grant
can close a request without merging. Both branches and the discussion stay
intact, and the same branches can be proposed in a new request.

In **Issues**, **Pull requests** or **Discussions**, try `author:@me` or
`in:comments "ready for review"`. Select a matching excerpt to open the
comment, even in a long thread. Filters and sorting stay in the URL.
Add `-commenter:@me` to find threads you have not commented on.
Use Markdown lists such as `- [ ] Review the change` in the description
to track progress. See [search examples and task lists (Russian)](docs/worklists.ru.md).

The [ordinary native profile](docs/native-ordinary-git.md) accepts up to
8 MiB per blob and 1 MiB per commit or tree including the Git header.
The combined graph can contain 32,768 objects and 128 MiB of canonical
content. Git LFS handles larger assets. Browser text previews remain
limited to 128 KiB. See [retaining reviews after deleting a branch](docs/native-branch-deletion.md).

#### A local review with rv

Use the same revision to find a line and see who last changed it. Substitute
the text, path and line range for your repository.

```sh
rv grep -n -F 'fn main' HEAD -- src
rv blame -L 1,10 HEAD -- src/main.rs
```

Without a revision, `rv grep` searches tracked working files and `rv blame`
reads `HEAD`. Use `rv grep --cached` for the staged version.

From the root of a test repository with a commit and an edited tracked file,
try the following commands. Creating a branch at HEAD preserves the worktree
and index. The last two commands stage tracked changes and show the result.

```sh
rv switch -c feature/review
rv log --oneline -n 5
rv ls-tree --name-only HEAD
rv show --name-status HEAD
rv status --porcelain=v1
rv diff --numstat HEAD
rv add -u
rv diff --cached
```

`rv diff main HEAD` compares two commits, including in a bare repository.
`rv show HEAD:path/to/file` writes the exact file bytes to standard output.
Revisions support HEAD, local branches, full lowercase SHA-1 IDs and one
first-parent suffix such as `~2`. Patches report additions and deletions
separately. Repository-local `.gitignore` files and `.git/info/exclude`
apply to untracked files. Use `rv check-ignore -- path/to/file` to check a
path and `rv ls-files --stage` to inspect the index. See the [Russian command
guide](docs/native-workflow.ru.md) for flags, exit codes and limits.

#### Developer checks

Run `bash scripts/verify-native.sh` from the repository root as a non-root
Linux or WSL2 user with Git, Python 3.11+, Rust and Cargo (tested with 1.85.1), GCC and
development libraries for OpenSSL, SQLite, zlib and libcurl. It tests the Rust
workspace and the standalone release checker with temporary repositories.
The runner uses the historical Python modules to generate disposable schema 6
data for the browser tests. No running server, existing database or deployment
is involved.

The native checks include [703 comparisons with stock Git](scripts/verify-native-cli.py).
To check an existing Linux binary separately, run
`python3 -IB scripts/verify-native-cli.py /path/to/rv` as a non-root user.
It stages files in independent indexes and compares directory history,
diffs, fixed-string searches and line attribution. It repacks objects halfway
through and finishes with `git fsck --strict`.

With the Python `playwright` package and its Chromium installed, run
`python3 -IB scripts/verify-native-ui.py` for an offline browser check.
It renders the fixtures in two languages at five viewport widths. Chromium
receives the native HTML, CSS and bundled fonts through request interception.
The checks cover keyboard navigation, the branch menu, clone URL, scoped
tokens, hidden discussions, merge visibility, search links, a 128 KiB
source preview with 4096 lines and commit views for text, binary files,
initial commits and empty changes. They also cover file history, navigation
between revisions, unchanged files, branch comparisons, PR forms, restored
drafts, list filters, comment links, Markdown task lists, both diff layouts,
line conversation controls for readers and writers, and expanding context
from the keyboard. Ten additional runs follow the
links from a search result through history and the patch to an exact line.
The browser test leaves form submission and server login to integration tests.
The Docker check runs [a separate HTTP test](scripts/verify-native-pull-open.py)
in its isolated proxy network. It signs in, pushes a branch with stock Git,
submits a stale form, opens a PR and posts a comment. It checks that changing
the diff layout returns to the same file, PR version and line, and that
viewed files are tracked per revision. It resolves and reopens threads,
checks the summary across two pages of replies, and tests fast-forward
and a divergent merge with independent edits to the same file. It compares
the result against `git merge-tree --write-tree`, checks both parents and
the message, and runs `git fsck --strict --full`. It also covers conflicts,
moved tips and repeat submissions. After container replacement it fetches
the result, advances both branches, and checks that the original review
survives and a retry cannot rewind the target.

#### Staging and reviewing a directory

From the repository root, replace `src` with the directory you want to review.

```sh
rv log --oneline -n 5 HEAD -- src
rv ls-tree -r --long HEAD -- src
rv show HEAD -- src
rv add -- src
rv ls-files --stage -- src
rv diff --staged -- src
rv restore --staged -- src
```

`rv add -- src` includes new files, changes and deletions under `src`.
`rv add -u -- src` updates tracked paths only. `rv add -A` or `rv add .`
stages changes across the repository. Check `rv status --short` before
staging everything. Ignored untracked paths are skipped during traversal.
Use `rv add -A -- config` when changing a file to a directory or vice versa.
A missing path that matches no index entries leaves the index unchanged.

`rv restore --staged -- src` restores this part of the index from HEAD and
preserves the working files. Newly added files become untracked, including
before the first commit. Only the staged form is supported.

`rv log -- README.md` selects commits that changed the named path, including
deletions. It follows first parents and treats a rename as deletion and
addition. `rv ls-tree HEAD:src` lists paths relative to that subtree.

Review tracked worktree changes with `rv diff` and the next commit with
`rv diff --staged` (alias `--cached`). Both accept files and directories after `--`.
Text patches use three lines of context and full object IDs. Files containing
NUL bytes are reported as binary without emitting their payload. Diffs are
limited to 100,000 lines per text input and 16 MiB of output. Over the search
budget, changed spans are replaced as a whole, preserving their contents.

#### PowerShell and WSL2

Build the CLI in the project's `rust/` directory under x86-64 Linux with
`cargo build --locked --offline --release -p rv-cli`. In PowerShell 7, run
`./scripts/rv.ps1 --version`. The script uses the default WSL2 distribution
and the current directory. When that distribution defaults to root, it runs
the CLI as UID and GID 1000 via `setpriv`. Use relative paths with forward
slashes and quote the literal separator in PowerShell, e.g.
`./scripts/rv.ps1 add '--' -file`. Commit identity comes from local Git
configuration or the `GIT_AUTHOR_NAME` and `GIT_AUTHOR_EMAIL` variables.

On drives that mark newly created files as executable, `rv init` writes
`core.filemode=false`. With this setting, `rv add` keeps existing executable
bits in the index and treats new files as regular files.

`rv --version` now shows `dev` for local builds. Release builds use the
same compiled `RV_RELEASE_VERSION` as the browser and release checker.

To check [0.30.0-rc.1 downloads](https://github.com/Dizory/RattleVCS/releases/tag/v0.30.0-rc.1)
offline, place both sets of three files in one directory and run
`python3 -IB scripts/verify_release.py arm64 ./downloads` (or use `amd64`).
This compares all six files to the tracked release plan, checks the notices,
source and runtime manifests and validates the Docker config and layers in
memory. It does not load or start images. The checks depend on having a
trusted copy of the release plan and do not establish publisher identity.

### Historical implementation through 0.29

RattleVCS is a self-hosted, experimental Git-compatible forge. The repository engine is our own Rattle implementation; clients can use ordinary Git over HTTPS. A Python service handles accounts, the web interface, repository APIs, collaboration and bounded orchestration. Git is a client and interoperability oracle in our tests, not the server implementation.

This is the main development repository for **all of RattleVCS**, not a translation mirror. The initial public source cut is based on Forge **0.26**. A source version is not a promise that a particular server is running it.

### What can I do?

* Create a private repository, grant a user or token repository-specific permissions, and use Git to push, fetch and clone.
* Browse files, history and branches; use Issues, Pull requests and Discussions. Ordinary repositories have fast-forward merges and selected non-overlapping text three-way merges. The opt-in Large profile has a different feature matrix.
* Search the contents or paths at a specific branch tip. Search returns a reason when it reaches a resource limit instead of reporting a partial search as exhaustive.
* Connect an MCP client with an explicit repository-scoped credential. Agents can perform the operations granted to them, not everything a site owner can do. Optional webhooks and off-host jobs are separate settings; connecting an AI client does not authorize sending repository contents to a model.

### First steps from source

Use a disposable Linux checkout and Python 3.11+ with SQLite for the source smoke suite. No provider key, real repository or deployment is needed:

```sh
python3 -B scripts/verify_source.py
```

This quick check does **not** build the native guests or test a running forge. See [source builds](docs/build.md) for compiling all five Rattle programs, Docker architecture and integration-test prerequisites. Never copy a production database or credentials into the checkout. Keep anonymous read/write disabled unless a particular documented release actually implements those modes.

### Where to help

[Roadmap](docs/roadmap.md) · [Language and accessibility contributions](docs/i18n.md) · [Report a bug or propose a feature](CONTRIBUTING.md). Status, hard limits and proof scope are documented rather than inferred from compatibility with one client.

The original project code is open source under the [MIT License](LICENSE). [Third-party licensing](docs/license-scope.md) is separate.

0.27 development branch: [features and schema 6 migration](docs/v027.md).

0.28 development branch: [English/Russian UI and how to contribute](docs/i18n.md).

0.29 development branch: [expanded bilingual UI](docs/i18n-029.md).

[Architecture direction: Rattle first, Rust for remaining host work](docs/ADR-0001.md). The current production service still uses Python.
