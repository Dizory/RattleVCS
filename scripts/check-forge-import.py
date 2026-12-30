#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline, read-only client check for the first push into an empty native Forge.

Stock Git supplies a local SHA-1 history. Optionally pipe a self-contained
pack through the release client's exact native parser with --rv /path/to/rv.
No credential or destination URL is required. No file names or bodies printed.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

MIB = 1024 * 1024
COUNT = 32768
GRAPH = 128 * MIB
PACK = 32 * MIB + 20
BLOB = 8 * MIB
TREE = 8192
OID = re.compile(rb"[0-9a-f]{40}")


class Refused(Exception):
    pass


@contextlib.contextmanager
def process(args, cwd, stdin=subprocess.DEVNULL):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="",
               GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1", LC_ALL="C")
    with subprocess.Popen(["git", "--no-pager", *args], cwd=cwd, stdin=stdin,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env) as child:
        try:
            yield child
            if child.stdin:
                child.stdin.close()
            if child.wait() != 0:
                raise Refused("Git could not read the complete local history. Check the revision and local objects.")
        finally:
            if child.poll() is None:
                child.kill()


def git(cwd, args, data=None, limit=1024):
    with process(args, cwd, subprocess.PIPE if data is not None else subprocess.DEVNULL) as child:
        if data is not None:
            child.stdin.write(data)
            child.stdin.close()
        result = child.stdout.read(limit + 1)
        if len(result) > limit:
            raise Refused("Incoming PACK exceeds 32 MiB plus trailer." if args[0] == "pack-objects"
                          else "Unexpected Git response.")
        return result


def entries(raw, oid):
    pos = count = 0
    links = []
    while pos < len(raw):
        space = raw.find(b" ", pos)
        end = raw.find(b"\0", space + 1)
        if space < pos or end <= space or end + 21 > len(raw):
            raise Refused(f"Malformed tree {oid}.")
        mode, name = raw[pos:space], raw[space + 1:end]
        if mode not in (b"40000", b"100644", b"100755"):
            why = {b"120000": "symbolic link", b"160000": "submodule"}.get(mode, "unsupported entry")
            raise Refused(f"Tree {oid} contains a {why}.")
        if (len(name) > 255 or name.lower() in (b"", b".", b"..", b".git")
                or re.search(rb"[\x00-\x1f\x7f/\\]", name)):
            raise Refused(f"Tree {oid} contains a name outside the ordinary Git profile.")
        links.append((raw[end + 1:end + 21].hex(), b"tree" if mode == b"40000" else b"blob"))
        pos = end + 21
        count += 1
        if count > TREE:
            raise Refused(f"Tree {oid} exceeds {TREE} entries.")
    return links


def metadata(cwd, objects):
    with process(["cat-file", "--batch"], cwd, subprocess.PIPE) as child:
        for oid, (kind, size) in objects.items():
            if kind == b"blob":
                continue
            child.stdin.write(oid.encode("ascii") + b"\n")
            child.stdin.flush()
            if child.stdout.readline(128).split() != [oid.encode(), kind, str(size).encode()]:
                raise Refused(f"Cannot read object {oid}.")
            body = child.stdout.read(size)
            if child.stdout.read(1) != b"\n":
                raise Refused("Incomplete local Git object.")
            if kind == b"tree":
                links = entries(body, oid)
            else:
                header, separator, _ = body.partition(b"\n\n")
                if not separator or len(header) + 1 > 65536:
                    raise Refused(f"Commit {oid} has an unsupported header.")
                parents = re.findall(rb"^parent ([a-f0-9]{40})$", header, re.M)
                if len(parents) > 16 or not re.match(rb"tree [a-f0-9]{40}\n", header):
                    raise Refused(f"Commit {oid} has an unsupported tree or parent list.")
                links = [(header[5:45].decode(), b"tree")] + [(p.decode(), b"commit") for p in parents]
            if any(objects.get(link, (None,))[0] != expected for link, expected in links):
                raise Refused(f"History is incomplete at {oid}. Fetch missing objects before importing.")


def report(cwd, revision, rv):
    if git(cwd, ["rev-parse", "--show-object-format"]).strip() != b"sha1":
        raise Refused("Only SHA-1 Git repositories can be imported.")
    if git(cwd, ["rev-parse", "--is-shallow-repository"]).strip() != b"false":
        raise Refused("Use a full clone. This repository is shallow.")
    tip = git(cwd, ["rev-parse", "--verify", "--end-of-options", revision + "^{commit}"]).strip()
    if not OID.fullmatch(tip):
        raise Refused("A local SHA-1 commit is required.")
    names = []
    with process(["rev-list", "--objects", "--no-object-names", tip.decode()], cwd) as child:
        for line in child.stdout:
            if not OID.fullmatch(line.rstrip(b"\n")):
                raise Refused("A referenced object was unavailable.")
            names.append(line)
            if len(names) > COUNT:
                raise Refused(f"History exceeds {COUNT} reachable objects.")
    # communicate drains output while writing OIDs, avoiding filled pipes on Windows.
    with process(["cat-file", "--batch-check"], cwd, subprocess.PIPE) as child:
        rows, _ = child.communicate(b"".join(names))
    objects = {}
    stats = dict(commit=tip.decode(), objects=len(names), graph_bytes=4, commits=0, trees=0,
                 blobs=0, largest_blob=0)
    for line in rows.splitlines():
        fields = line.split()
        if len(fields) != 3 or not OID.fullmatch(fields[0]) or not fields[2].isdigit():
            raise Refused("Missing Git object. Use a complete local clone.")
        oid, kind, size = fields[0].decode(), fields[1], int(fields[2])
        if kind not in (b"blob", b"commit", b"tree"):
            raise Refused(f"Unsupported object {oid}.")
        stats[kind.decode() + "s"] += 1
        canonical = len(kind) + 2 + len(fields[2]) + size
        if kind == b"blob":
            stats["largest_blob"] = max(size, stats["largest_blob"])
            if size > BLOB:
                raise Refused(f"Blob {oid} is {size} bytes. Limit is {BLOB}. Check the complete history and LFS.")
        elif canonical > MIB:
            raise Refused(f"Commit or tree {oid} exceeds 1 MiB with its Git header.")
        stats["graph_bytes"] += 4 + canonical
        if stats["graph_bytes"] > GRAPH:
            raise Refused("Reachable Git graph exceeds 128 MiB with framing.")
        objects[oid] = (kind, size)
    if len(objects) != len(names) or tip.decode() not in objects:
        raise Refused("Could not enumerate the requested revision.")
    metadata(cwd, objects)
    data = git(cwd, ["pack-objects", "--stdout", "--revs", "--delta-base-offset", "--quiet"],
               tip + b"\n", PACK)
    if data[:8] != b"PACK\0\0\0\x02" or int.from_bytes(data[8:12], "big") != len(objects):
        raise Refused("Unexpected pack profile or incomplete history.")
    stats["pack_bytes"] = len(data)
    if rv:
        checked = subprocess.run([str(Path(rv).resolve(strict=True)), "forge", "check-import", tip.decode()],
                                 input=data, capture_output=True, timeout=150)
        if checked.returncode:
            raise Refused("The native client rejected this Git PACK. Check object and delta compatibility.")
        native = json.loads(checked.stdout)
        if not isinstance(native, dict) or any(native.get(k) != v for k, v in stats.items()):
            raise Refused("The native and stock Git readers disagree on this history.")
        stats["lfs_pointers"] = native.get("lfs_pointers", 0)
    stats["native_verified"] = bool(rv)
    return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, default=Path.cwd(), help="local working or bare repository")
    parser.add_argument("--revision", default="HEAD", help="local commit to publish as main")
    parser.add_argument("--rv", help="path to a locally built rv executable for exact PACK checks")
    parser.add_argument("--json", action="store_true", help="print a machine-readable report")
    args = parser.parse_args()
    try:
        stats = report(args.directory, args.revision, args.rv)
    except (Refused, OSError, subprocess.SubprocessError, ValueError) as err:
        message = str(err) if isinstance(err, Refused) else "Cannot complete the local check. Verify the repository, Git and rv paths."
        if args.json:
            print(json.dumps({"ok": False, "error": message}))
        else:
            print("Import check failed:", message, file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(dict(ok=True, **stats), sort_keys=True))
    else:
        print("Commit:", stats["commit"])
        print(f"Objects: {stats['objects']}/{COUNT} ({stats['commits']} commits, {stats['trees']} trees, {stats['blobs']} blobs)")
        print(f"Graph: {stats['graph_bytes']}/{GRAPH} bytes. PACK: {stats['pack_bytes']}/{PACK} bytes.")
        print(f"Largest blob: {stats['largest_blob']}/{BLOB} bytes.")
        print("Native PACK verified." if args.rv else "Local size and metadata checks passed. Use --rv for native verification.")
        print("One branch only. LFS data, other refs, permissions and remote storage are checked separately.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
