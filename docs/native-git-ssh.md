# Optional SSH transport for native ordinary Git

Add an Ed25519 public key under **Account → SSH keys**. In the repository’s **Code** menu, copy its SSH URL. A registered key uses the account’s current repository rights. The native owner checks the key and those rights for every advertisement, fetch and push, and again under the transaction that publishes a branch. Revocation applies to the next Git request on an open SSH session. Re-registering the same public key creates a new registration.

The OpenSSH companion performs public-key authentication. Its lookup process runs as UID 65530. Its `git` account runs as UID 65531, with the bridge executable as the login shell. Both connect to the owner’s private Unix socket, and the owner checks the peer UID for each operation. Stock Git uses protocol v0 for this transport. It goes through the same ordinary Git handler and publication barriers as HTTPS, including branch protection, release tags, fast-forward checks and receipt verification. HTTPS continues to serve Git LFS and the classic large lane.

## Docker and Dokploy

Build the companion from `rust/` with `docker build -f owner/ssh/Dockerfile -t rattlevcs-git-ssh .`. Use the same reviewed revision for the owner and companion. With the verified Docker Application profile, include the [optional Compose overlay](../examples/native-git-ssh.compose.yaml) or apply its `server` and `git-ssh` settings to the Dokploy project. The overlay assumes the native service is named `server`. Preserve the existing native volume bindings, trusted TLS proxy, host, stop grace period and readiness check. The owner command adds `--ssh-port` with the published external port. Keep the existing merge flag only if it was already enabled.

Set `RV_SSH_RUN` to a new dedicated directory owned by `65532:65532` with mode `0711`. The owner mounts it read-write and the companion mounts it read-only at `/run/rattlevcs-git-ssh`. The directory contains the runtime socket only. Give the companion access to a separate read-only `RV_SSH_HOST_KEYS` directory owned by root with a stable server key named `host_ed25519` at mode `0600`. The owner uses its current non-root startup profile. The companion needs the same kernel UID mapping as the owner and has no access to the Forge volumes, authentication database or operator API credentials.

Set `RV_SSH_IMAGE` to the verified companion image. `RV_SSH_PORT` defaults to 2222 and is used in the repository’s clone URL. `RV_SSH_BIND` defaults to `127.0.0.1` for qualification. For an external service, use the authorized host IPv4 address and allow the published TCP port for the same hostname as the web service. Clients pin the companion’s server key before connecting. Adding the overlay leaves the owner's HTTPS ingress on its existing network and port. Use the existing verified owner handoff when enabling or disabling SSH. With the unmodified startup command, the web interface has no SSH settings or clone URL and the owner has no Unix broker.

Registration accepts public Ed25519 keys, with up to 16 per account and 512 per instance. The optional schema lives in the existing workspace database and is created on first successful registration. The operator’s host key stays in the companion’s read-only mount. Users keep their SSH private keys in their clients.

## Verify on Linux

Build the pinned native binaries with `cargo build --manifest-path rust/Cargo.toml --release --locked --offline --workspace --bins -j2`. With stock Git, OpenSSH server and client, Python 3, OpenSSL, `ip`, and `unshare` installed, run the disposable fixture as root on Linux. It requires the same system libraries as the native image. It creates private mount and network namespaces and runs only against freshly initialized stores and generated keys. The daemon runs in a separate mount and PID namespace with the companion’s capability set and a read-only view of the Unix socket directory.

```sh
sudo bash scripts/test-native-web-ssh.sh "$PWD/rust/target/release" /usr/sbin/sshd
```

The fixture exercises web enrollment, live ACL changes, forced-command restrictions, clone, fetch, push, branch deletion, `git fsck --strict --full`, revocation of an active session, verified restart and startup with SSH disabled. The Compose overlay requires qualification with the target Docker engine and Dokploy project before public exposure.

## Existing manual grants

The original companion configuration still accepts a root-managed `authorized_keys` file and per-key Git grants. Its distinct `sshd_config.rattlevcs` uses the ordinary owner's smart-HTTP routes over loopback. Existing installations may keep this configuration and their shared network namespace. Revoke the underlying Git token before withdrawing a manual key so that an already authenticated channel loses repository access on its next Git request.

The forced command has this shape, with the actual loopback owner port and the existing UID 65531 credential file at mode 0400 inside its private mode 0700 directory.

```text
restrict,command="/usr/local/bin/rv-ssh-git 127.0.0.1:18080 /run/rv-git-grants/example" ssh-ed25519 <public-key-body>
```
