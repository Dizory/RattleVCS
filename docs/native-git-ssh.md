# Optional SSH transport for native ordinary Git

`rv-ssh-git` connects an OpenSSH forced command to the native owner's smart-HTTP Git routes over loopback. Git ACLs, revoked tokens, branch rules, fast-forward checks, object verification and durable receipts are enforced by the same owner used for HTTPS. The companion mounts neither repository data nor the authentication database. The native ordinary Git bounds apply to both transports.

The OpenSSH daemon authenticates a public key. An operator binds that key to a dedicated Git token for the same repository and principal. Create a read token for clone and fetch or a write token for push. The bridge reads this token from a private file and checks it through the owner on every Git exchange. Revoke the token in the forge first when removing an SSH grant, then remove its key and credential file. This order also withdraws access from an already authenticated SSH session on its next Git exchange.

## Companion setup

Build the companion from a reviewed Rust source tree using `docker build -f owner/ssh/Dockerfile -t rattlevcs-git-ssh .` in `rust/`. The build uses the same workspace lockfile. The runtime has OpenSSH and the native bridge. Its `git` account runs as UID and GID 65531, with the bridge itself as its login shell. The daemon accepts public-key authentication and disallows forwarding, terminal allocation and environment overrides.

At the companion's `/etc/rattlevcs-git-ssh`, mount a root-owned, read-only directory containing the operator's `host_ed25519` key and `authorized_keys`. Use modes 0600 for the host private key and 0444 for `authorized_keys`. At `/run/rv-git-grants`, mount a read-only directory owned by UID 65531 with mode 0700. Grant files must be owned by that UID and have mode 0400. Use a separate public key and grant file for each repository. The grant file has three lines, with the Git account name and its dedicated token on the last two lines.

```text
RATTLE-GIT-SSH-V1
example-user
<dedicated repository Git token>
```

Each public key has a fixed command. The first example assumes the ordinary owner listens at `127.0.0.1:18080`. Replace the public-key placeholder with the complete OpenSSH public key and use the actual owner port for your native deployment.

```text
restrict,command="/usr/local/bin/rv-ssh-git 127.0.0.1:18080 /run/rv-git-grants/example" ssh-ed25519 <public-key-body>
```

For a Compose application with an existing native service named `forge`, an optional overlay can place the companion in the same network namespace as that service. The owner remains reachable to the bridge on loopback. Publish the SSH listener on the service that owns the network namespace. The example binds the host port to loopback for qualification.

```yaml
services:
  forge:
    ports:
      - "127.0.0.1:2222:2222"
  git-ssh:
    image: rattlevcs-git-ssh
    profiles: [git-ssh]
    network_mode: service:forge
    read_only: true
    security_opt: [no-new-privileges:true]
    tmpfs:
      - /run/sshd:mode=0755,size=1m
    volumes:
      - ./ssh-config:/etc/rattlevcs-git-ssh:ro
      - ./ssh-grants:/run/rv-git-grants:ro
```

Clients pin the companion's host key and use the repository slug, for example `ssh://git@127.0.0.1:2222/sandbox.git`. The ordinary lane supports Git protocol v0 for this SSH path.

## Verification and integration

The isolated acceptance fixture `scripts/verify-native-git-ssh.py` uses libssh only as the test listener. It generates disposable Ed25519 keys, uses stock OpenSSH and Git, refuses a different key and repository, clones, pushes, runs `git fsck --strict --full`, revokes the mapped Git grant through the browser, and checks that the formerly valid SSH session principal can no longer read or push. The packaged OpenSSH companion needs its own build and launch check on the target host before use. The referenced listener interfaces are described in the [libssh server API](https://api.libssh.org/stable/group__libssh__server.html).

The optional companion keeps key assignment operator-managed. A browser key registry can use these same Git grants when it can revoke the corresponding authorization in the owner's transaction. Key removal in a metadata-only database should trigger revocation of the live Git grant before removing the mapping delivered to OpenSSH.
