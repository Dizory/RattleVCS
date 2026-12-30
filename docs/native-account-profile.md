# Native Forge account and profile

Open **Profile settings** from the account menu to edit the display name and bio. The profile link opens the card seen by other signed-in Forge users. The card includes up to 20 recent Git, issue, pull request and discussion activities. Each viewer sees activity from repositories they can currently read. Hidden discussion content stays hidden.

Open **Password and sessions** from the account menu to review active browser sessions. Each row shows the stored expiry and identifies the current browser. End one session from its row or choose **Sign out other sessions** to keep this browser signed in. Existing sessions use their stored expiry after the application restarts.

Changing your password requires the existing password and a matching new password and confirmation. The native browser uses the existing OpenSSL password verifier and schema 6. A successful change issues a new cookie and CSRF token for this browser, increments the account revision and signs out earlier browser sessions. Previously issued agent credentials tied to the old revision become invalid. Personal Git access tokens retain their own expiry and revocation rules.

The paired workspace stores profile settings alongside other Forge features. Coordinated backups after a verified stop include both the auth database and its workspace. Apply the existing operator verification process when restoring a backup, since an older auth state can restore previously revoked authority.

`scripts/test-docker-native.sh` runs the account fixture on disposable stores. It checks signed-in profile visibility, scoped activity, stale forms, invalid passwords, cross-site submission, individual and bulk session revocation, and password and profile persistence after replacement. The operator reset and login regression runs separately after the restarted account fixture.
