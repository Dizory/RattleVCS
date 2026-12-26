# RattleVCS

[Русский](README.ru.md) · [Architecture & limits](docs/architecture.md) · [Contribute](CONTRIBUTING.md) · [Security](SECURITY.md)

### Native 0.30 development

The native server and `rv` CLI live in [rust/](rust/). The
[0.30.0-rc.1 notes](release/0.30.0/README.md) describe the published snapshot.
Changes on this development branch are separate from that release.
See the [physical ARM64 test report (Russian)](docs/arm64-030.ru.md)
and [machine-readable results](docs/arm64-030.json) for the scope of both runs.

Run `bash scripts/verify-native.sh` from the repository root as a non-root
Linux or WSL2 user with Git, Python 3.11+, Rust and Cargo (tested with 1.85.1), GCC and
development libraries for OpenSSL, SQLite, zlib and libcurl. It tests the Rust
workspace and the standalone release checker with temporary repositories.
The runner uses the historical Python modules to generate disposable schema 6
data for the browser tests. No running server, existing database or deployment
is involved.

With the Python `playwright` package and its Chromium installed, run
`python3 -IB scripts/verify-native-ui.py` for an offline browser check.
It renders 20 fixtures in two languages at five viewport widths. Chromium
receives the native HTML, CSS and bundled fonts through request interception.
The checks cover keyboard navigation, the branch menu, clone URL, scoped
tokens, hidden discussions and merge visibility. No form is submitted and
server authentication is outside this test.

On this branch `rv add path/to/file` also stages deletion of a tracked file.
List files explicitly. A missing path absent from the index leaves the entire
batch unstaged and the index unchanged.

Use `rv restore --staged path/to/file` to remove a change from the next
commit. This restores the index entry from HEAD and leaves the working
tree untouched. Newly added files become untracked, even before the first
commit. Specify exact files, using `--` before names that start with a dash.
Only the staged form is supported. It cannot discard working files.
When replacing a file with a directory or vice versa, name both paths,
for example `rv add config config/default.toml`. No directory is added recursively.

Review tracked worktree changes with `rv diff` and the next commit with
`rv diff --staged` (alias `--cached`). Both accept exact paths after `--`.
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
