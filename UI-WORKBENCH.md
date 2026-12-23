# Repository workbench: presentation contract

The application now uses a single global command bar and a repository work area. The code
view prioritizes the current reference, branch selection and clone instructions, then the
real file tree, README and bounded branch history. Repository switches and branch changes
are normal links. On narrow screens Code, Issues and pull requests stay reachable directly.
The remaining eligible sections are available in the native More disclosure. Account
language, access and sign-out use the existing forms, not a second sidebar.

This is a transitional SSR presentation layer for public Forge 0.29. It does not change the
Git runtime, Rattle/Rust policy, PAT/ACL decisions, SQLite schema, PR rules, or MCP/API actions.
Use only existing authorization-backed view data in these portable HTML components:

| Fragment | Trusted input | Existing behavior |
| --- | --- | --- |
| App bar and repository chooser | signed-in session, Store.visible inventory | links to visible repository; no alternate lookup |
| Repository header and tabs | slug, actual feature flags, checked repository permission | existing Code, Issues, PRs, Discussions, Settings routes |
| Revision and file workspace | verified branch, optional tip, list/preview/safe README | existing pinned tree, branch, file and scope-aware search |
| Collaboration list and forms | existing issue/PR/discussion record and action affordances | existing POST actions, CSRF and server-side authorization |
| Access and account disclosures | existing membership/settings context and locale | existing access, token and locale controls |

Do not render unavailable actions as if operational. Read-only views have no owner controls.
All authored identifiers and text take the existing escaped or bounded README render path.
The UI uses no client framework, scripts, external CSS or external font requests. The
monochrome theme follows OS color mode. Native disclosure, link and form semantics are
shared across locales; use English and Russian keys without translating repository names.

The alternative concept images were used only during visual design. They are not shipped
as UI assets. Actual browser evidence is from disposable synthetic authenticated fixtures
with stock Git content, not any operator's repository, deployment or screenshot.

## Local verification

Run rendering and locale unit tests with:

    python3 -B -m unittest test_forge_ui test_forge_i18n028 test_forge_workbench

Use the existing localhost-only browser fixtures for true navigation, access, content,
locale and action tests. Run Chromium with a separately installed binary; it is not a
production dependency. Desktop and phone layouts are tested in light and dark modes.
The installed Primer asset build instructions and notices are in
[THIRD_PARTY/primer](THIRD_PARTY/primer/README.md).
