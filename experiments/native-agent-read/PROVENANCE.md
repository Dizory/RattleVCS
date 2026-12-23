# Provenance

Combined public base Git tree
`b4525a37b806a0275adec724ecce397d27a5d6bf`. Only this experiment directory
is added. The detached public 0.29 oracle/Git helper source is exactly tree
`3c1142759fdb72b24eb1f17cc5230df10b5941af`.

First-party sources carry the standard MIT text from public Forge 0.29. The
frozen consolidated unified source and earlier repository-views source
receipts are recorded in `SOURCE-ORIGIN.tsv`. Native application logic is unchanged; a generated data-file comment
now references the correct Unicode permission notice. The public source builder checks the complete Rattle input closure
and preserves the original whole-program/no-proof build. Public QA replaces
only the original deployment archive loader; the independent reference HTTP
server code and existing comparison cases are retained.

The five identical public 0.29 Git parsing modules and prior native-host
branch policy are reused, not redistributed twice. Compiler setup and notices
are documented in the sibling [native-host lab](../native-host/PROVENANCE.md).
The verified external Rattle distributor archive is pinned to upstream
`3237c1496bb7566637d2bacf51c67d8c984d4e56`. No compiler, ELF, static library,
private key, captured traffic, database or deployment settings are bundled.
System [SQLite](https://sqlite.org/copyright.html) and
[OpenSSL](https://openssl-library.org/source/license/index.html), the platform
libc and optional [QEMU](https://www.qemu.org/docs/master/about/license.html)
stay external and retain their own terms. The QA emulator is a separately
verified operator input; using x86 emulation does not establish ARM support.

## Unicode 15.0.0 subject categories

`native/printable.rs` contains a **modified range projection**, not a copy
of Unicode Character Database files or CPython source. The [Unicode 15.0.0
release notice](https://github.com/unicode-org/unicodetools/blob/main/unicodetools/data/ucd/15.0.0/ReadMe.txt)
attributes data to Unicode, Inc. (2022); its
[versioned categories](https://github.com/unicode-org/unicodetools/blob/main/unicodetools/data/ucd/15.0.0/extracted/DerivedGeneralCategory.txt)
are the upstream property source. The reference implementation's
[CPython 3.12 Unicode data generator](https://github.com/python/cpython/blob/v3.12.0/Tools/unicode/makeunicodedata.py)
pins those same Unicode categories to 15.0.0. Our generator uses that
standard-library interface, retains only contiguous ranges where code point
is U+0020 or the general category is not C or Z, and checks equivalence
to Python isprintable for all 1,114,112 Unicode code-point positions.

The combined archive's older Debian notice referred to Unicode 10.0 and was
not reused. The published projection is separately accompanied by
[Unicode License V3](https://www.unicode.org/license.txt) in
[notices/Unicode-data.txt](notices/Unicode-data.txt), not relicensed MIT.
The release notice refers to the publisher's
[Unicode terms](https://www.unicode.org/copyright.html). To verify the local
projection byte for byte, run `python3.12 -B derive_printable.py --check`
with Unicode 15.0.0; no original Unicode database file or CPython source is
copied or required at runtime.

The collaboration increment updates the same native module rather than introducing a parallel HTTP implementation. The source archive for source-tip reconciliation has digest `5379e741e35c529669e7d87351da9c13851a7f95cb4c5bf734b92b786739d9a4`. Test provisioning uses the detached public 0.29 checkout; no live-data files or deployed archive are necessary.
