# RattleVCS

[Русский](README.ru.md) · [Architecture & limits](docs/architecture.md) · [Contribute](CONTRIBUTING.md) · [Security](SECURITY.md)

RattleVCS is a self-hosted, experimental Git-compatible forge. The repository engine is our own Rattle implementation; clients can use ordinary Git over HTTPS. A Python service handles accounts, the web interface, repository APIs, collaboration and bounded orchestration. Git is a client and interoperability oracle in our tests, not the server implementation.

This is the main development repository for **all of RattleVCS**, not a translation mirror. The initial public source cut is based on Forge **0.26**. A source version is not a promise that a particular server is running it.

### What can I do?

* Create a private repository, grant a user or token repository-specific permissions, and use Git to push, fetch and clone.
* Browse files, history and branches; use Issues, Pull requests and Discussions. Ordinary repositories have fast-forward merges and selected non-overlapping text three-way merges. The opt-in Large profile has a different feature matrix.
* Search the contents or paths at a specific branch tip. Search returns a reason when it reaches a resource limit instead of reporting a partial search as exhaustive.
* Connect an MCP client with an explicit repository-scoped credential. Agents can perform the operations granted to them, not everything a site owner can do. Optional webhooks and off-host jobs are separate settings; connecting an AI client does not authorize sending repository contents to a model.

In the 0.29 pilot, open **Code → a file → File history**. Choose a change
to view the file at that revision. Both profiles cover the last 20
first-parent commits at that exact path. If the branch moves, reopen the
file from **Code**. See [optional ARM64 readers](docs/build.md#optional-arm64-browser-readers).

In **Issues**, **Pull requests** or **Discussions**, try `author:@me` or
`in:comments "ready for review"`. Select a matching excerpt to open the
comment, even in a long thread. Filters and sorting stay in the URL.
Add `-commenter:@me` to find threads you have not commented on.
Use Markdown lists such as `- [ ] Review the change` in the description
to track progress. See [search examples and task lists (Russian)](docs/worklists.ru.md).

In the pilot, use **Quote reply** to open an editable quote in a new tab.
Open **Preview** before publishing a post or comment.
Owners and authors with write access can edit an open issue and tick items
in its description. A stale form keeps the draft on a conflict page.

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
