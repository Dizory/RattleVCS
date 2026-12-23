"""Bounded native blob-stream corpus from real stock Git PACK bytes.

Examples (offline; no Forge server is required or implied):
  python3 -B test_stream_native_corpus.py
  python3 -B test_stream_native_corpus.py --qemu /path/to/qemu-x86_64
  python3 -B test_stream_native_corpus.py --json /outside/release/results.json

Focused component measurements include the Rattle or QEMU process only, not
Python Forge, Nginx, stock Git, kernel page cache or a physical ARM system.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import signal
import struct
import subprocess as sp
import tempfile
import time


HERE = Path(__file__).resolve().parent
MIB = 1024 * 1024
CHUNK = MIB


def require(value, explanation):
    if not value:
        raise AssertionError(explanation)


def _git_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and not k.upper().endswith("_PROXY")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    return env


def git(cwd, *args, input=None):
    run = sp.run(["git", *args], cwd=cwd, env=_git_env(), input=input,
                 capture_output=True, timeout=100, check=False)
    require(run.returncode == 0, f"Stock Git failed: {args[0]} ({run.returncode})")
    return run.stdout.strip()


def _pack(cwd, out, ids, *options):
    with out.open("wb") as stream:
        run = sp.run(["git", "pack-objects", "--stdout", *options], cwd=cwd, env=_git_env(), input=ids,
                     stdout=stream, stderr=sp.PIPE, timeout=100)
        require(run.returncode == 0, "Could not make a local stock-Git PACK fixture")


def _repo(path):
    path.mkdir(mode=0o700)
    git(path, "init", "--object-format=sha1", "-b", "main", "-q")
    return path


def _bytes_at(path, size, kind, seed):
    """Fixture bytes written and hashed incrementally, not kept in process RAM."""
    rand = random.Random(seed)
    repeat = (b"Forge local synthetic ordinary Git blob.\n" * (CHUNK // 38 + 2))[:CHUNK]
    sha = hashlib.sha256()
    with path.open("wb") as stream:
        remain = size
        while remain:
            count = min(CHUNK, remain)
            piece = rand.randbytes(count) if kind == "noise" else repeat[:count]
            require(len(piece) == count, "Fixture writer used an unexpected chunk size")
            sha.update(piece)
            stream.write(piece)
            remain -= count
    return sha.hexdigest()


def _index(cwd, archive):
    git(cwd, "index-pack", str(archive))
    return archive.with_suffix(".idx")


def _rows(cwd, index):
    entries = {}
    for row in git(cwd, "verify-pack", "-v", str(index)).splitlines():
        parts = row.split()
        if len(parts) not in (5, 7) or len(parts[0]) != 40:
            continue
        oid, kind, size, packed, offset, *delta = parts
        entries[oid] = dict(kind=kind, size=int(size), packed=int(packed), offset=int(offset), delta=delta)
    require(bool(entries), "Stock Git verify-pack provided no object records")
    return entries


def _object_header(stream, offset):
    stream.seek(offset)
    flag = stream.read(1)
    require(bool(flag), "Missing Git object header in synthetic pack")
    first = value = flag[0]
    size, shift = value & 15, 4
    while value & 128:
        flag = stream.read(1)
        require(bool(flag) and shift < 64, "Unusable Git object header in synthetic pack")
        value = flag[0]
        size |= (value & 127) << shift
        shift += 7
    return (first >> 4) & 7, size, stream.tell()


def _member(archive, record):
    with archive.open("rb") as stream:
        header = stream.read(12)
        require(len(header) == 12 and header[:4] == b"PACK" and int.from_bytes(header[4:8], "big") in (2, 3),
                "Not a normal stock-Git PACK")
        kind, size, cursor = _object_header(stream, record["offset"])
        if kind != 3 or record["kind"] != b"blob" or record["delta"]:
            raise ValueError("Direct blob stream must begin at ordinary Git type 3, not a delta")
        require(size == record["size"], "Independent Git verifier disagrees with Git packed blob header")
        length = record["packed"] - (cursor - record["offset"])
        require(0 < length <= archive.stat().st_size - cursor - 20, "Invalid bounded compressed member length")
        stream.seek(cursor + 2)
        code = stream.read(1)
        require(bool(code), "No DEFLATE block in stock fixture")
    return cursor, length, (code[0] >> 1) & 3


def _copy_range(source, offset, length, path):
    with source.open("rb") as inp, path.open("wb") as out:
        inp.seek(offset)
        while length:
            part = inp.read(min(CHUNK, length))
            require(bool(part), "Fixture PACK ended before requested member")
            out.write(part)
            length -= len(part)


def _rss(pid):
    values = {}
    try:
        for row in Path(f"/proc/{pid}/status").read_text().splitlines():
            key, _, part = row.partition(":")
            if key in ("VmRSS", "VmHWM"):
                values[key] = int(part.split()[0])
    except (OSError, ValueError):
        pass
    return values


def _allocated(path):
    try:
        data = path.stat()
        return data.st_blocks * 512
    except FileNotFoundError:
        return 0


def _run_blob(cmd, source, offset, out, size, mode, *, succeeds=True):
    start = time.monotonic()
    observed, hwm, disk = 0, 0, 0
    with source.open("rb", buffering=0) as inp, out.open("wb") as output:
        inp.seek(offset)  # Physical inherited descriptor offset, not buffered logical tell.
        process = sp.Popen([*cmd, mode, str(size)], stdin=inp, stdout=output, stderr=sp.DEVNULL,
                           start_new_session=True)
        while True:
            stat = _rss(process.pid)
            observed = max(observed, stat.get("VmRSS", 0))
            hwm = max(hwm, stat.get("VmHWM", 0))
            disk = max(disk, _allocated(out))
            pid, status, usage = os.wait4(process.pid, os.WNOHANG)
            if pid:
                process.returncode = os.waitstatus_to_exitcode(status)
                break
            if time.monotonic() - start > 100:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=10)
                raise AssertionError("Native blob process exceeded the fixture time limit")
            time.sleep(0.01)
    require((process.returncode == 0) is succeeds, f"Native decoder status unexpected: {mode} ({process.returncode})")
    return dict(seconds=round(time.monotonic() - start, 3), wait4_maxrss_KiB=usage.ru_maxrss,
                proc_observed_rss_KiB=observed, proc_observed_hwm_KiB=hwm,
                stdout_allocated_bytes=max(disk, _allocated(out)), stdout_bytes=out.stat().st_size)


def _check_output(path, size, digest, member_length=None):
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        remain = size
        while remain:
            block = stream.read(min(CHUNK, remain))
            require(bool(block), "Native blob output ended early")
            sha.update(block)
            remain -= len(block)
        if member_length is not None:
            consumed = stream.read(8)
            require(len(consumed) == 8 and struct.unpack(">Q", consumed)[0] == member_length,
                    "Decoder reported the wrong compressed-member length")
        require(not stream.read(1), "Native blob output has unexpected trailing bytes")
    require(sha.hexdigest() == digest, "Native stdout differs byte-for-byte from stock Git's source blob")


def _commit(repo, title):
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=Forge Test", "-c", "user.email=fixture@example.invalid", "commit", "-qm", title)
    return git(repo, "rev-parse", "HEAD")


def _workstation(work):
    # Model an existing Git project whose stock pack already carries deltas.
    # Work on a private mirror, never repack or change the original staging/source.
    project = _repo(work / "packed-workstation-source")
    asset = project / "sample.bin"
    _bytes_at(asset, MIB, "noise", 821337)
    base = _commit(project, "First version")
    base_blob = git(project, "rev-parse", "HEAD:sample.bin")
    with asset.open("r+b") as stream:
        stream.seek(50000)
        stream.write(b"synthetic nearby change\n")
    tip = _commit(project, "Similar later version")
    tip_blob = git(project, "rev-parse", "HEAD:sample.bin")
    git(project, "repack", "-adf", "--window=10", "--depth=50")
    source_packs = sorted((project / ".git/objects/pack").glob("*.idx"))
    require(len(source_packs) == 1, "Expected one ordinary workstation pack")
    old_pack = source_packs[0].with_suffix(".pack")
    with old_pack.open("rb") as stream:
        old_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    packed = _rows(project, source_packs[0])
    delta_records = [r for r in packed.values() if r["delta"]]
    require(bool(delta_records), "Ordinary workstation packing did not create its expected delta")
    for record in delta_records:
        try:
            _member(old_pack, record)
        except ValueError:
            pass
        else:
            raise AssertionError("Direct-only PACK fixture preflight accepted a stock Git delta")

    thin = work / "stock-thin.pack"
    _pack(project, thin, tip + b"\n^" + base + b"\n", "--revs", "--thin", "--window=10", "--depth=50")
    check = _repo(work / "thin-verifier")
    # A stock Git verifier with the excluded base can make this client-produced
    # thin pack whole. Its verified offset proves the base was outside the pack.
    git(check, "fetch", str(project), base.decode())
    with thin.open("rb") as stream:
        fixed = sp.run(["git", "index-pack", "--stdin", "--fix-thin"], cwd=check, stdin=stream,
                       env=_git_env(), capture_output=True, timeout=60)
    require(fixed.returncode == 0, "Stock Git could not complete its own thin fixture")
    pack_id = fixed.stdout.strip().split()[-1].decode()
    completed = _rows(check, check / ".git/objects/pack" / ("pack-" + pack_id + ".idx"))
    thin_blob = completed[tip_blob]
    require(thin_blob["delta"] and thin_blob["delta"][-1] == base_blob and
            completed[base_blob]["offset"] >= thin.stat().st_size - 20,
            "Fixture pack was not actually thin against the excluded base")
    with thin.open("rb") as stream:
        kind, _, _ = _object_header(stream, thin_blob["offset"])
    require(kind == 7, "Stock thin fixture does not carry an external REF_DELTA representation")

    mirror = work / "disposable-no-delta-mirror.git"
    git(work, "clone", "--mirror", "--no-local", str(project), str(mirror))
    git(mirror, "repack", "-adF", "--window=0", "--depth=0")
    new_packs = sorted((mirror / "objects/pack").glob("*.idx"))
    require(new_packs and all(not row["delta"] for i in new_packs for row in _rows(mirror, i).values()),
            "Repacking disposable stock Git mirror still emitted delta entries")
    require(git(mirror, "rev-parse", "refs/heads/main") == tip, "Non-delta mirror rewrote the workstation's Git tip")
    git(mirror, "fsck", "--strict")
    with old_pack.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == old_digest,
                "Preparing import fixture touched original workstation pack")
    return dict(source_delta_objects=len(delta_records), thin_bytes=thin.stat().st_size,
                external_base_bytes=completed[base_blob]["size"], repacked_no_delta=True, unchanged_git_tip=True)


def exercise(work, cmd, label):
    objects = _repo(work / "fixture-git")
    witness = work / "after-member.txt"
    witness.write_bytes(b"Another normal Git blob follows the larger member.\n")
    next_id = git(objects, "hash-object", "-w", str(witness))
    report = dict(mode=label, sample_interval_ms=10, measurements=[], workstation=_workstation(work),
                  memory_note="/proc VmHWM is from the post-exec decoder/QEMU image. wait4 includes the Python fork before exec. Neither includes page cache or other services.")
    for size_mib, kind in ((24, "noise"), (24, "pattern"), (32, "noise"), (32, "pattern")):
        tag, size = f"{size_mib}MiB-{kind}", size_mib * MIB
        raw = work / (tag + ".bin")
        archive = work / (tag + ".pack")
        wrapped = work / (tag + ".zlib")
        result = work / (tag + ".out")
        digest = _bytes_at(raw, size, kind, 120013 + size_mib)
        oid = git(objects, "hash-object", "-w", str(raw))
        _pack(objects, archive, oid + b"\n" + next_id + b"\n", "--window=0", "--depth=0", "--no-reuse-object")
        index = _index(objects, archive)
        records = _rows(objects, index)
        require(set(records) == {oid, next_id}, "Stock fixture contains unexpected entries")
        offset, compressed, btype = _member(archive, records[oid])
        require(offset + compressed == records[next_id]["offset"], "Stock witness blob did not immediately follow fixture member")
        _copy_range(archive, offset, compressed, wrapped)
        strict = _run_blob(cmd, wrapped, 0, result, size, "--strict")
        _check_output(result, size, digest)
        member = _run_blob(cmd, archive, offset, result, size, "--member")
        _check_output(result, size, digest, compressed)
        if size_mib == 24 and kind == "noise":
            _run_blob(cmd, archive, offset, result, size, "--strict", succeeds=False)
            with wrapped.open("r+b") as stream:
                stream.truncate(compressed - 1)
            _run_blob(cmd, wrapped, 0, result, size, "--strict", succeeds=False)
            _run_blob(cmd, archive, offset, result, 32 * MIB + 1, "--member", succeeds=False)
        report["measurements"].append(dict(case=tag, blob_bytes=size, pack_bytes=archive.stat().st_size,
                                           member_bytes=compressed, deflate_first_block_type=btype,
                                           sha256=digest, strict=strict, member=member))
        for path in (raw, archive, wrapped, index, result):
            path.unlink()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--blobstream", type=Path, default=HERE / "rv-blobstream")
    parser.add_argument("--qemu", type=Path, help="Use the x86-64 native binary via this QEMU user-mode runner")
    parser.add_argument("--json", type=Path, help="Optional local measurement report")
    args = parser.parse_args()
    cli = [str(args.blobstream.resolve(strict=True))]
    if args.qemu:
        cli.insert(0, str(args.qemu.resolve(strict=True)))
    with tempfile.TemporaryDirectory(prefix="rv-stream-native-") as temp:
        result = exercise(Path(temp), cli, "QEMU x86-64 user mode" if args.qemu else "native x86-64")
    if args.json:
        args.json.write_text(json.dumps(result, indent=2) + "\n")
    for row in result["measurements"]:
        print(f"{row['case']}: stock PACK member={row['member_bytes']} bytes; exact strict/member; "
              f"post-exec HWM strict/member={row['strict']['proc_observed_hwm_KiB']}/{row['member']['proc_observed_hwm_KiB']} KiB; "
              f"time={row['strict']['seconds']}/{row['member']['seconds']}s")
    print("PASS: stock Git type-3 PACK, exact SHA-256 and member boundary, strict bounds; real delta/thin outside "
          "the direct subset; disposable delta-free mirror preserves source commit and original pack")


if __name__ == "__main__":
    main()
