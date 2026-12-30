# Native Forge account and profile

Open **Profile settings** from the account menu to edit the display name and bio. The profile link opens the card seen by other signed-in Forge users. The card includes up to 20 recent Git, issue, pull request and discussion activities. Each viewer sees activity from repositories they can currently read. Hidden discussion content stays hidden.

Open **Password and sessions** from the account menu to review active browser sessions. Each row shows the stored expiry and identifies the current browser. End one session from its row or choose **Sign out other sessions** to keep this browser signed in. Existing sessions use their stored expiry after the application restarts.

Changing your password requires the existing password and a matching new password and confirmation. The native browser uses the existing OpenSSL password verifier and schema 6. A successful change issues a new cookie and CSRF token for this browser, increments the account revision and signs out earlier browser sessions. Previously issued agent credentials tied to the old revision become invalid. Personal Git access tokens retain their own expiry and revocation rules.

## Two-factor sign-in

Open **Password and sessions** and follow **Two-factor authentication**. Confirm the current password and scan the QR code in a time-based authenticator. The Docker build renders this QR code locally. You can also expand the key and enter it manually. Setup expires in ten minutes. Enter a six-digit code to confirm and sign out other browser sessions. Save all eight single-use backup codes outside Forge before leaving the receipt. The setup key and backup codes appear only once.

On subsequent web sign-ins, enter the password, then a new code from the app or one unused backup code. A code used to finish enrollment has already been consumed. The sign-in challenge expires after three minutes. Five incorrect second-factor attempts pause verification for five minutes. **Replace backup codes** and **Disable** require the password and a valid second factor. Replacing the list invalidates all previous codes. Resetting a forgotten password leaves the authenticator enabled. Keep the backup codes available if the device is lost.

The second step protects browser sign-in. Existing repository-scoped Git tokens, SSH keys and agent tokens use their own authorization rules. Manage and revoke these separately.

Forge uses [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html) with a 30-second step, six digits and the SHA-1 authenticator profile. The local QR uses the [authenticator key URI](https://github.com/google/google-authenticator/wiki/Key-Uri-Format). The workspace retains the encrypted authenticator secret and digests of backup codes. The client never sends an enrollment secret to an external QR service. The offline build without the `enrollment-qr` feature supports manual setup with the same verifier.

## Backup and verification

After a verified stop, back up the entire installation including the auth database, the paired `workspace.sqlite3`, and the protected `.rv-workspace-key-v1` file together. Apply the existing operator verification process on restore. Restoring an older auth state can restore revoked authority or used codes. Never serve an MFA-enabled installation with an older browser that does not enforce the second step.

`scripts/test-docker-native.sh` runs the account fixture on disposable stores. It checks signed-in profile visibility, scoped activity, stale forms, invalid passwords, cross-site submission, individual and bulk session revocation, and password and profile persistence after replacement. The two-factor fixture uses a separate synthetic account and checks enrollment, challenges, replay rejection, backup-code rotation and persistence. The operator reset and login regression runs separately after the restarted account fixture.
