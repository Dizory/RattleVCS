# Native repository catalogue

Open the repository settings to edit its description and up to 12 topics. The description is searchable from the Forge home page. Topics use lowercase letters, digits and hyphens, and the repository's Code page links to the matching catalogue filter. An archived repository remains visible to authorized viewers. Restore it to update shared details again.

Stars and pins belong to the signed-in user and can be set on the Code page, including for archived repositories. Profile settings link to the user's starred and pinned repositories. The home catalogue filters by name or description, topic, personal star or pin, and archive state. The star count includes people who currently have repository access. The catalogue and profile never list who starred a repository or expose another user's pins.

The paired Rust browser keeps these records in the instance-bound workspace database while preserving auth schema 6. The three catalogue tables are created together on the first successful catalogue write. Details and their topics update together using the form's current version. A stale form returns HTTP 409. Personal writes name only an action, and the browser records the resulting state for the currently authorized session. Removing repository access hides the affected preferences and removes that user's star from the aggregate. If access returns, the existing preferences become effective again.

`scripts/test-docker-native.sh` runs `verify-native-catalogue.py` through the HTTP edge before and after the paired service is replaced. It exercises owner and reader forms, CSRF, a stale version, escaped descriptions, archive restrictions, combined filters, hidden topics, access revocation and restoration, and independent preference removal after restart.
