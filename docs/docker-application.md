# Docker deployment of Forge

This branch builds the Forge web service with the in-tree native Rust packet
tools. The production image is built on ARM64. It does not depend on a local
Rattle compiler, the historical guest executables or QEMU.

## Updates

Push to `production` for the release image `ghcr.io/dizory/rattlevcs:latest`.
The native development environment is managed in the `dev` branch. Changes
to `main` do not deploy either environment. The workflow tests its own fresh
volumes and publishes both a commit-specific tag and the channel tag. Only
after publication does it notify the corresponding Dokploy Application.
Do not merge incompatible storage layouts from one environment into the other.

Use a separate GitHub environment for each branch. Restrict its deployment
branch policy to that exact branch. Put the application's **Deployments →
Webhook URL** in that environment's Actions secret `DOKPLOY_WEBHOOK`. No
Dokploy API key, host SSH key or account password is needed in GitHub.
The workflow checks the webhook response. Verify convergence in **Deployments**
and **Logs**. The production login endpoint is `/login`.

## Fresh installation

Create a Dokploy Application with the Docker provider and a single replica.
Use three new named volumes at `/data`, `/forge` and `/lfs`. Set
`RV_PUBLIC_HOST` to the lowercase public DNS name (without scheme or port).
Configure a matching HTTPS domain on port 8081 and enable automatic
deployment. Leave the host ports unpublished. Use **Stop First** for updates
and rollback, with at least 45 seconds for shutdown.

Prepare an empty volume set once, offline. The following example assumes
`IMAGE` is the tested commit-specific image, `PREFIX` is the chosen volume
prefix and `RV_PUBLIC_HOST` matches the application configuration. Supply
the owner password on standard input using your secret manager.

```bash
docker run --rm -i --network none --cap-drop ALL \
  --security-opt no-new-privileges -e RV_PUBLIC_HOST \
  -v "$PREFIX-data:/data" -v "$PREFIX-forge:/forge" -v "$PREFIX-lfs:/lfs" \
  --entrypoint python3 "$IMAGE" /opt/rv/docker_init.py owner
```

The installer refuses nonempty, shared or missing mounts. Keep the three
volumes together across deployments. Stop the application before archiving
them and verify the backup before removing any storage. Dokploy manages
public TLS. Each container start issues a separate internal certificate
for the loopback checks. The original bootstrap certificate stays pinned
as the Forge instance identifier, even after its validity period ends.

## Local verification

```bash
docker build -f Dockerfile.dokploy -t forge-check .
bash scripts/test-docker-forge.sh forge-check
```

On an isolated Docker host the smoke test initializes empty volumes,
refuses reinitialization, checks authentication and routing, replaces the
container, checks it again and removes only its private test volumes.
