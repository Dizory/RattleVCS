# Signed offline ARM GNU SDK and nested-QEMU test

The AMD64 Linux build has an optional cross target. The Smart HTTP Rust host
is static AArch64 musl; the PAT Rust adapter is separately AArch64 GNU and links
to Debian ARM64 SQLite/OpenSSL. Protocol/PAT-policy/Git Rattle guests remain
x86-64 ELF. This avoids assuming Rattle currently targets ARM natively.

Obtain an already trusted Debian archive keyring from your system
(`/usr/share/keyrings/debian-archive-keyring.gpg`). Stage the signed Debian
**trixie 13.8** `Release` and `Release.gpg` in both AMD64 and ARM64 index
directories, then in each directory put its own `main/binary-ARCH/Packages.xz`
named `Packages.xz`. Keep the architecture's pinned `qemu-user` package
next to its index. Put all other exact packages listed in
[`scripts/arm-debian-pins.tsv`](scripts/arm-debian-pins.tsv) into a separate
package directory. Use [Debian's archive](https://www.debian.org/distrib/archive)
or an operator-verified [Debian Snapshot](https://snapshot.debian.org/)
copy. Do not use a key from the same unverified bundle, unverified replacements,
or treat this historical package set as a deployed-OS security baseline.

The preparer uses GnuPG verification against the host keyring, checks the
signed index sizes/digests and each exact local package, then builds a private
sysroot from only those packages. QEMU executables come from their matching
signed packages. Requires GnuPG, `dpkg-deb`, GNU `tar` and Python 3.11+;
no installation, privileges, downloads or external hosts are used in the
build/rehearsal. ARM requires both GNU and musl Rust std 1.85.1 components
installed and available again as original Rust distribution archives for
byte verification. Do not use generated outputs outside the test.

```sh
# Using the same environment as README, with the ARM Rust std archives supplied.
scripts/build.sh /absolute/public-029-source /absolute/new-build-directory \
  /absolute/amd64-index /absolute/arm64-index /absolute/debian-packages
scripts/verify.sh /absolute/public-029-source /absolute/new-build-directory
```

The second script tests both native AMD64 and actual AArch64 Linux ELF through
AMD64 `qemu-aarch64`. For Rattle execution in the latter case it calls an
actual AArch64 build of `qemu-x86_64`. A short standalone QA shim handles
nested emulation of the PAT guest; the lab host and adapter are not x86
substitutes. The GNU adapter resolves platform libraries from the prepared
ARM64 sysroot. Tests use stock Git on the outer host via ephemeral localhost
only. An outside network interface is not needed; loopback TCP must be
available. This proves neither the kernel/loader of physical ARM boards nor
the packaging/permissions of a deployed service.

The verified cross build attests the pinned inputs, not bit-reproducible
whole-OS builds. If the exact historical metadata/package set isn't available,
the portable x86 build remains independent; an updated cross SDK needs a new
reviewed pin table and revalidation, not skipping signature/hash checks.
