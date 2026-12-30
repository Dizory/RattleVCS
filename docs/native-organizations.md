# Native organizations and teams

Open **Organizations** from the repository workspace navigation. An instance owner can create an organization, add people, assign organization roles, attach enrolled repositories and manage team membership and access. Each repository can belong to one organization. Organizations and their teams are visible to their members and instance owners.

| Role | Organization tools |
|---|---|
| Member | View the organization, its teams and repositories they can already access |
| Organization administrator | Also create and rename teams |
| Organization owner | Also rename the organization |
| Instance owner | Manage roles, repositories, membership, grants and removal |

An organization always retains at least one owner. Organization roles leave the instance account role intact. Team grants can give repository viewer or contributor access. An instance account with the reader role retains the reader's write limits. Creating or increasing a team grant requires an enrolled writable repository and an authenticated instance owner.

Repository Settings edits direct access and shows inherited access from teams. The effective grant is the highest of the direct grant and grants from current teams. Removing a member, a team, a team grant or a repository link recomputes access. Git tokens that exceed the remaining access are revoked in the same transaction. The native browser and stock Git transport both use the same effective grant.

## Storage and restart

Organizations use the existing workspace database alongside the enrolled authorization database. The native owner publication gate covers both databases during membership and grant changes. Both use the SQLite DELETE rollback journal. The paired transaction changes team data, direct-grant records, effective authorization and token revocations together. The schema-6 authorization database format and the workspace version remain valid. Existing development workspaces acquire the organization tables when first opened with this build.

For backup and recovery testing, stop the owner and copy the authorization and workspace databases with the paired custody records. Use a disposable copy for a rehearsal. Keep both databases together when restoring a verified copy. Before rolling back to a build that supports the workspace but lacks organization management, remove organization grants with this build if they should cease to apply, then complete a verified stop. Use the resulting current authorization database so the rollback preserves intervening revocations.

## Verification

`scripts/verify-native-organizations.py IP STATE_PATH` runs in the isolated native Docker or network-namespace fixture after the ordinary lifecycle test has enrolled `fresh-repo`. Pass the disposable owner password on standard input and use an empty private path for the disposable state file. Run the same command with `--reopen` after a verified restart. It checks localized controls, organization role restrictions, CSRF, rollback on a rejected form, repository isolation, real Git clone and push, restart, team removal, direct grant preservation and Git token revocation.
