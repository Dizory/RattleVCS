# Import a repository into native Forge

Open **Import repository** from the catalogue or from `/repos/new`. Enter a name for the new private repository. Forge creates an empty destination and opens its import instructions, with the destination HTTPS URL and a link to create a repository Git token with Write access.

Run [the offline import check](native-ordinary-git.md#check-an-existing-repository-locally) on a complete local clone. Run the displayed commands from the branch you want to publish. Use your Forge username and the Write token if Git prompts for credentials. The command pushes the current `HEAD` and its reachable history to `refs/heads/main`. Extra branches, tags, issues and LFS file contents need separate transfers. The instruction page accepts no source URL or credentials and initiates no network operation.

For Git LFS, ensure the client has its local hooks installed and that the required binary objects are present before pushing. The Basic transfer endpoint supports up to 64 MiB per object, 256 files and 256 MiB per repository. Verify the destination with a fresh clone, `git fsck --strict --full` and `git lfs fsck`. The latter checks actual LFS contents in the selected checkout. Fetch other required revisions separately.

Use **Check import status** after Git completes. The page reads the current destination `main` and links to Code. Compare its commit with `git rev-parse HEAD` in the source checkout. If the push is rejected, check the reported authentication or repository limit and inspect the destination with the displayed `git ls-remote` command before retrying.

`scripts/verify-native-import.py` accepts a bundle produced by `git bundle create <bundle> HEAD` from a local RattleVCS checkout. In a disposable, enrolled native pair, pass the isolated edge address and the bundle path and provide the synthetic owner bootstrap through standard input. Run the same script with `--reopen` after a verified replacement. The fixture checks the browser wizard and token scopes, pushes with stock Git, and verifies the destination using a fresh clone, strict `git fsck`, the native README, commit history and file view.
