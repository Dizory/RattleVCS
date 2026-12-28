# Native Forge on Dokploy

The `dev` branch publishes the ARM64 Docker image `ghcr.io/dizory/rattlevcs:dev`
and an immutable-by-convention `sha-<full commit>` tag. The separate
`production` branch uses its own Dockerfile, image channel and stores.
The default branch does not trigger a deployment.

## Application settings

Create one Docker Application for this environment. Choose one replica,
**stop-first** for updates and rollback, a 240-second stop grace period and
pause on failure. Select **DNS round robin** for the endpoint mode. Connect
it to the Dokploy network containing `dokploy-traefik`. Leave the default
image command and health check in place. Do not publish host ports.

In Domains set a dedicated HTTPS hostname with Let's Encrypt, port **18081**
and path `/`. Set `RV_PUBLIC_HOST` to the same bare hostname. The private
edge only accepts requests from the single directly resolved proxy address.
After changing the proxy address, redeploy the application.

Enable Auto Deploy. Store the application's deploy URL in the GitHub
environment secret `DOKPLOY_WEBHOOK`, restricting the environment to the
`dev` branch. The workflow tests the build, publishes both tags, then sends
the registry event for this channel. Production has a separate environment
secret and branch restriction. A successful webhook acknowledges queueing.
Check Dokploy's deployment status, the running image revision and the site
before treating an update as complete.

## Storage and replacement

This development profile supports one previously enrolled native anchor
with its LFS copy. It requires the original device and inode identities.
An operator prepares the profile once, after a verified full-v2 stop, while
the previous service is disabled. Preserve a cold backup and the complete
grant history outside the application. The image never creates a user,
adopts arbitrary stores, repairs a receipt or contacts the Docker daemon.

Use Docker local volumes backed by dedicated host paths with `type=none`,
`device=<absolute source>`, and `o=bind,ro` or `o=bind,rw`. Attach them under
`/srv/rattlevcs/<name>` in the Dokploy Application. The configuration is a
separate read-only mount at `/etc/rattlevcs`. The operator layout and record
ordering live in [docker-native-layout.sh](../scripts/docker-native-layout.sh).

| Name | Backing directory under the instance | Mode |
| --- | --- | --- |
| legacy | legacy | ro |
| active | active | rw |
| journal | journal | rw |
| control | control | rw |
| active-ro | active | ro |
| reader-trust | application/reader-trust | ro |
| active-auth-rw | active/auth | rw |
| writer-trust | application/writer-trust | ro |
| lfs-original | lfs-original | ro |
| lfs-copy | lfs-copy | rw |
| lfs-enrollment | lfs-enrollment | rw |
| pr-trust | application/pr-trust | ro |
| edge-spool | edge-spool | rw |
| browser-trust | application/browser-trust | ro |
| shutdown | application/shutdown | rw |
| configuration | application/operator-config | ro |

The supervisor holds an exclusive lock throughout its lifetime. It validates
the read-only policy and grants, store identities, mount roles, registry,
Git history and LFS inventory on each start. The current task's mount IDs
are resolved only for the explicit Docker enrollment formats. Classic
namespace-specific records retain their original semantics.

A verified stop and a fresh offline inspection are required to publish
`shutdown/ready`. An interrupted write or an unsupported store layout
blocks the next start. Preserve all volumes and logs for inspection. Never
rename `active` to `ready` or copy a stale receipt into place. A file-level
restore to new inodes requires operator-reviewed enrollment.

## Verification

Run the native checks as a regular Linux user. On a disposable Docker host
the integration test creates a synthetic private instance, verifies a
full-v2 handoff, rejects invalid launch states and replaces the Docker
container twice. It uses no existing data or public routes.

```bash
bash scripts/verify-native.sh
docker build -f Dockerfile.dokploy -t native-check .
sudo bash scripts/test-docker-native.sh native-check
```
