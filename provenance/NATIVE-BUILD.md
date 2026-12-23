# Build all five native guests from source

Audited Forge 0.26 deployment archive SHA-256:
`358d3d9cf393442abda2fd9ec6dfe5a2b5dc01a71f1667587e00222e6f9588a3`.
It contains `core-source-v07/` (historical directory name) with all five
guest entry files and the separate proof crate. No missing source was found
for the five shipped guests. Build on **x86-64 Linux with AVX2** with the pinned
Rattle environment, Bash, GNU utilities and sufficient scratch space.
The resulting executables are x86-64 Linux; they are not native ARM64
binaries. The existing ARM64 deployment launches the guest via QEMU.

## Pin the external toolchain

- [Unofficial community release](https://github.com/mikamika06/rattleup/releases/tag/rattle-3237c1496),
  asset `rattle-x86_64-linux.tar.zst`, 924,747,905 bytes.
- SHA-256 of archive:
  `71fce15c5c67b74e81a5236d9e5d1a3018adb6ad7244cd82bafa6cd810b3d78f`.
- Official source: [Anthropic Rattle](https://github.com/anthropics/rattle) at
  `3237c1496bb7566637d2bacf51c67d8c984d4e56`. Prefer following its pinned
  compiler bootstrap instructions if independent toolchain provenance is needed.
  This audit used the verified community prebuild; it did **not** bootstrap
  or formally audit the compiler. Upstream labels Rattle a research preview.
- Verify the archive **before** extracting or running it. The wrapper and
  compiler pins below are not a substitute for verifying the full toolchain.

```sh
printf '%s  %s\n' \
  71fce15c5c67b74e81a5236d9e5d1a3018adb6ad7244cd82bafa6cd810b3d78f \
  rattle-x86_64-linux.tar.zst | sha256sum -c -
tar --zstd -xf rattle-x86_64-linux.tar.zst
export RATTLE_HOME="$(realpath rattle-x86_64-linux)"
sh scripts/build-native.sh /absolute/new-guest-output
```

The script verifies the pinned compiler and wrapper themselves, checks the
four copied proof inputs, compiles an independent AnTT verdict and executes
it, then compiles/records the five ELF files in the new output directory.
It only writes the new directory and a temporary private cache. It does
not overwrite the source checkout or the historical checksums.

| Guest | Rattle entry source | Shipped .26 SHA-256 |
| --- | --- | --- |
| `rv-core` | `object.rs` | `90847d8be48fa91eac3a68938d0eacbd05046d44e9482e4e11531e34bec29e1a` |
| `rv-pack` | `pack_cli.rs` | `8a8bccd320442c641c4b0b121b5b2abcc689b40af498bc4bc20616815ad01876` |
| `rv-indexpack` | `import_cli.rs` | `58bcdb9f1d963e99ff70eb0424141cb9cf324670f7aa9fb2124835902c41b6c9` |
| `rv-blobstream` | `blob_stream.rs` | `1ce9489cc7a3512764cd951c275c13bd7bebbc78475df9cbec3c9d72d80ece45` |
| `rv-deltastream` | `delta_stream.rs` | `33cd2ff8b3917bed7c63288d21fdd28baf2582ded0eb2c5ec4280cb453b50e88` |

## Rebuild evidence and limits

Under the pinned compiler the verified source bytes match the historical
input trees, including the separate proof tree. Compiling with these bytes
at their original source placements produced **five byte-for-byte matches**
to the 0.26 shipped ELF files. The exact same 0.26 sources also built all
five guests in a freshly extracted checkout. The resulting **file SHA-256s
differ at that new path**: absolute build paths are embedded in the old
ELF. A second rebuild at the same fresh source path, using the provided
script and a new compiler cache/output, reproduced all five fresh files
byte for byte. Do not compare a fresh checkout's new build against the historic ZIP
manifest. Use the newly produced checksum files, and test interoperability.
For a future reproducible public artifact, use a stable public source path
in a controlled build environment, compare independent rebuilds there,
and check that no private path is embedded. The old ELF are not suitable
as a source-export dependency.

The independent AnTT proof verdict is a bounded proof crate, not a proof
of the full Git stack or of the compiler. The five guest builds use the
pinned wrapper's default **unproved** mode. Native smoke tests use synthetic
Git repositories and validate ordinary protocol/format interoperability.
Against the fresh ELF with freshly generated SHA manifests,
`python3 -B -m unittest -q test_forge_git test_blobstream test_deltastream`
passed **14/14**. This is not a fresh physical ARM deployment or a
reproducible whole-container claim. A source-only GitHub export should keep the native sources,
not the old executable blobs.
