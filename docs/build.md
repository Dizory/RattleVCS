# Building and checking RattleVCS from source

## 1. Quick, offline source checks

From the repository root, with Python 3.11 or newer on Linux:

```sh
python3 -B scripts/verify_source.py
```

This parses the public Python files and runs focused tests against disposable SQLite databases. It requires neither an external AI service nor deployment access. The GitHub source-smoke workflow runs the same command with a read-only repository token and no deployment credentials; a green check is not a full release qualification.

## 2. Build the five native guest programs

Rattle's `.rs` inputs here use its Rust-like dialect. **Use the Rattle toolchain, not Cargo/rustc.** Use an x86-64 Linux build environment and a trusted, pinned Rattle distribution with `bin/rattle-run`. Set `RATTLE_HOME` to its unpacked directory. See the provenance documentation shipped with this source tree for the tested compiler and notices. Do not point it at unreviewed toolchains from issue comments.

```sh
sh scripts/build-native.sh /absolute/path/to/new-guest-output
```

This compiles the core, pack writer, importer, blob streamer and delta applier and checks the included small contracts. Do not publish local build artefacts: binaries can encode host build paths. Build provenance and functional interoperability are different from reproducible bytes across build directories.

## 3. Docker target

With Docker Buildx, on Linux with the named build context pointing at the **directory containing the pinned archive**, not the source checkout:

```sh
docker buildx build \
  --build-context rattle_toolchain=/absolute/path/to/verified-archive-directory \
  --platform linux/amd64 --load -t rattlevcs-forge:dev .
```

The Docker build uses a separate local toolchain context and verifies the archive digest. Guest compilation runs without network access; base image/package installation may need network. The example Compose file is an unexposed bootstrap, not a public reverse proxy or a full production topology. Do not publish a port or enable callbacks just to run a build check. For native ARM64 images an x86-64 build stage and the explicit QEMU runtime are required. A public-source build is distinct from an operator's private deployment archive.

## 4. Test the actual server, not just the syntax

A meaningful release test uses an empty synthetic deployment, ordinary Git clients, a temporary repository and stock Git's object checker. Exercise clone/push/fetch/fsck, scope revocation, at least one denied cross-repository read, backup/restore on stopped disposable volumes and desktop/mobile UI. Confirm the ARM64 target using QEMU for the x86-64 guests if you claim ARM support. A native-only smoke run does not establish ARM memory, speed or replica behavior.

No real user data, provider calls or cloud credentials are needed for local core development. Treat each installation's host name, storage paths, accounts, certificates, runner identity and access tokens as private deployment inputs; do not check them into the public repository.

For a scratch checkout that will run the Python Git/large-object test fixtures,
build to the repository root, where the transport looks for the helpers:

```sh
sh scripts/build-native.sh .
python3 -B arm-probe.py
python3 -B -m unittest -v test_forge_git test_blobstream test_deltastream test_public_config
```

All emitted host executables and local manifests are Git-ignored. Client Git,
Git LFS, Nginx/OpenSSL, Chromium/Playwright and the MCP SDK are optional test
prerequisites for the relevant suites. No tool runs a model or provider test.

Historical upgrade/rollback and exact-archive checks are optional release
tests. Older runtime and ZIP inputs are not distributed here: supply verified,
disposable inputs under ignored `fixtures/releases/` or via the explicit
`RV_TEST_*` option in the respective fixture. Historical tests may deliberately
require old native checksums; a fresh local rebuild is not an equivalent
historic artifact. Assertions about an operator-specific Compose recipe are
explicitly skipped. Application-level safety checks for stopped locks,
schema/marker integrity, copies and rollback retain their fixture requirements.

For schema-6 tests with a verified public .26 fixture, see [0.27 upgrade notes](v027.md).

## Optional ARM64 browser readers

For the 0.29 pilot, a small Rust entry point links the existing Rattle
source modules for verified loose objects, graph links and packed refs.
The pack reader builds directly from `pack_cli.rs`. This solves a specific
host problem on ARM64. Repeated QEMU startups could exhaust the 12-second
budget for a file with 20 changes. The adapters apply to ordinary file
browsing and history, and to Large Git file history. Push, ref publication
and Smart HTTP keep using the five original programs.

From a clean source tree on Linux with Rust 1.85.1, the target standard
library and an existing pilot image, build a second image like this.

```sh
rustup target add aarch64-unknown-linux-musl
sh scripts/build-browse-readers.sh browse-readers
(cd browse-readers && sha256sum -c SHA256SUMS)
docker build --platform linux/arm64 --network=none -f Dockerfile.browse \
  --build-arg PILOT_IMAGE=rattlevcs:pilot -t rattlevcs:pilot-readers .
```

Use a matching base image from this checkout. The build script requires a
new output directory. It only uses the local compiler. The regular image
works without the optional directory. When the directory is present, both
programs must be installed as executable files in the application image.
Removing the overlay restores the original readers without a data migration.

To compare both implementations on an x86-64 Linux host, use a separate
checkout with the five Rattle programs and run the following commands.

```sh
sh scripts/build-browse-readers.sh browse-readers x86_64-unknown-linux-gnu
python3 -B -m unittest -v test_browse_readers test_forge_file_versions test_forge_large_browse
```

See the [ARM64 measurements and limits in Russian](browse-readers.ru.md).
