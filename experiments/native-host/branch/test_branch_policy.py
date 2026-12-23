"""Deterministic Rattle-vs-exact-public-.29 policy checks on synthetic names only."""
from argparse import ArgumentParser
import os
from pathlib import Path
from random import Random
import statistics
import subprocess
import tempfile
import time

STAMP = b"RBP1"
PREFIX = b"refs/heads/"


def u16(n):
    return n.to_bytes(2, "big")


def item(s):
    return u16(len(s)) + s


def group(items):
    return u16(len(items)) + b"".join(map(item, items))


def text(raw):
    return raw.decode("utf-8", "replace")


def driver(prefix, bare, count, kind, *, rc=0):
    p = subprocess.run(prefix, input=STAMP + kind + bare, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4)
    if p.returncode != rc or (rc and p.stdout) or (not rc and not p.stdout.startswith(STAMP)):
        raise AssertionError(f"Unexpected guest reply status for {kind!r}: {p.returncode}")
    assert len(p.stdout) == (0 if rc else len(STAMP) + count)
    return p.stdout[len(STAMP):]


def words(rng, count, pool, lo=0, hi=203):
    return [bytes(rng.choice(pool) for _ in range(rng.randint(lo, hi))) for _ in range(count)]


def random_short(rng):
    good = b"abcdefghijklmnopqrstuvwxyzABCXYZ0123456789"
    later = good + b"_-"
    parts = [bytes([rng.choice(good)]) + bytes(rng.choice(later) for _ in range(rng.randrange(7)))
             for _ in range(rng.randint(1, 6))]
    return b"/".join(parts)


def run(prefix, oracle, multi):
    rng = Random(25117)
    cases = [b"", b"HEAD", b"head", b"HEAD/HEAD", b"/main", b"main/", b"one//two", b"-a", b"abc-def_",
             b"one/-neg", b"one/.cache", b".git", b"bad.lock", b"one@{two", b"tabs\t", b"line\nend",
             b"nul\0name", b"refs/tags/a", b"feature/edge", bytes(range(128)), b"x"*63, b"x"*64, b"x"*65,
             b"/".join([b"x"]*8), b"/".join([b"x"]*9), b"x"*64+b"/"+b"y"*64+b"/"+b"z"*62,
             b"x"*64+b"/"+b"y"*64+b"/"+b"z"*63, b"x"*192, b"x"*193, b"x"*203,
             "русский/语".encode(), "Δ".encode(), b"bad\xc0\xafname", b"odd\xffchar"]
    cases += words(rng, 4096, tuple(range(256)))
    cases += words(rng, 4096, b"abcXYZ019_-/")
    cases += [random_short(rng) for _ in range(4096)]
    wire = [PREFIX+s for s in cases if len(s) <= 192] + [b"refs/tags/main", b"refs/heads", b"main", b"HEAD",
                                                            b"refs/remotes/origin/main", b"refs/heads/feature//no"]
    wire += words(rng, 4096, b"refs/headstacyfm_-.XYZ0129\0\xff")
    for op, inputs, expect in ((b"V", cases, lambda x: oracle.good_branch(text(x))),
                                 (b"W", wire, oracle.good_wire_branch)):
        for pos in range(0, len(inputs), 256):
            block = inputs[pos:pos+256]
            result = driver(prefix, group(block), len(block), op)
            assert result == bytes(bool(expect(raw)) for raw in block)
    max_names = [b"d%02d/b%03d" % (x, x) for x in range(128)]
    max_dirs = [b"p%04d/xdir" % i for i in range(1280)]
    assert driver(prefix, group(max_names) + group(max_dirs), 1, b"I") == b"\1"
    assert driver(prefix, group(max_names) + group([max_names[0]]), 1, b"I") == b"\0"
    # Classic's checkout can have 128 flat packed refs in addition to its
    # 1280-entry loose scan. The framed bridge must fit both inventories.
    wide_names = [b"A"*59+b"%05d"%i+b"/"+b"B"*64+b"/"+b"C"*62 for i in range(128)]
    wide_dirs = [b"D"*59+b"%05d"%i+b"/"+b"E"*64+b"/"+b"F"*60 for i in range(1280)]
    assert driver(prefix, group(wide_names) + group(wide_dirs), 1, b"I") == b"\1"
    driver(prefix, group(max_names) + group([*max_dirs,b"dir-more"]), 0, b"I", rc=2)
    for _ in range(48):
        pool = sorted(set(random_short(rng) for _ in range(rng.randrange(10, 33))) | {b"main", b"f", b"f/g"})
        names = rng.sample(pool, rng.randrange(12))
        dirs = rng.sample(pool, rng.randrange(4))
        locks = rng.sample(pool, rng.randrange(4))
        candidate = rng.choice(pool + [b"main/f", b"feature", b"f/g/a"])
        good = all(text(n) not in set(map(text, dirs)) and not oracle.name_conflict(text(n), list(map(text, names)))
                   for n in names)
        assert driver(prefix, group(names) + group(dirs), 1, b"I") == bytes([good])
        expected = oracle.name_conflict(text(candidate), list(map(text, names)))
        assert driver(prefix, item(candidate) + group(names), 1, b"C") == bytes([expected])
        own = bool(rng.getrandbits(1))
        def old_large(c, names, d, l):
            try:
                multi._namespace(text(c), set(map(text, names)), set(map(text, d)), set(map(text, l)), own_lock=own)
                return 0
            except multi.GraphError as exc:
                return {"Large Git branch namespace conflict or pending lock":1,
                        "Large Git branch count exceeds limit":2,
                        "Create main before creating another Large Git branch":3}[str(exc)]
        want = old_large(candidate, names, dirs, locks)
        assert driver(prefix, item(candidate)+bytes([own])+group(names)+group(dirs)+group(locks), 1, b"L") == bytes([want])
    full = [b"main", *[b"branch%d" % i for i in range(15)]]
    for cand, now, dirs, locks, own, want in (
        (b"main", [], [], [], False, 0), (b"other", [], [], [], False, 3),
        (b"branch0", full, [], [], False, 0), (b"overflow", full, [], [], False, 2),
        (b"feature", [b"main", b"feature/cam"], [], [], False, 1),
        (b"feature", [b"main"], [], [b"feature"], False, 1),
        (b"feature", [b"main"], [], [b"feature"], True, 0),
        (b"feature", [b"main"], [], [b"feature/child"], True, 1),
        (b"HEAD", [b"main"], [], [], False, 4),
    ):
        request = item(cand)+bytes([own])+group(now)+group(dirs)+group(locks)
        assert driver(prefix, request, 1, b"L") == bytes([want])
    for msg, op in [(b"",b""), (b"",b"X"), (b"\0\1",b"V"), (u16(257),b"V"), (group([b"x"*204]),b"V"),
                    (group([b"x",b"x"])+group([]),b"I"), (group([b"bad.lock"])+group([]),b"I"),
                    (group([b"x"])+b"j",b"V"), (bytes(272*1024),b"V"),
                    (item(b"main")+b"\2"+group([])+group([])+group([]), b"L")]:
        driver(prefix,msg,0,op,rc=2)

    with tempfile.TemporaryDirectory(prefix="branch-policy-stock-") as tmp:
        def git(*args):
            return subprocess.check_output(["git","-C",tmp,*args],stderr=subprocess.DEVNULL)
        git("init","--initial-branch=main")
        (Path(tmp)/"synthetic.txt").write_text("branch policy integration\n")
        git("add","synthetic.txt")
        git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-m","test")
        git("branch","feature/finish"); git("branch","Feature/second"); git("branch","third")
        refs = git("for-each-ref","--format=%(refname)","refs/heads").splitlines()
        assert len(refs) == 4 and driver(prefix, group(refs), len(refs), b"W") == bytes([1]*4)
        branches = [ref[len(PREFIX):] for ref in refs]
        assert driver(prefix,group(branches)+group([b"Feature",b"feature"]),1,b"I") == b"\1"
        assert driver(prefix,item(b"feature")+group(branches),1,b"C") == b"\1"
        assert driver(prefix,item(b"featur")+group(branches),1,b"C") == b"\0"
    print(f"PASS {len(cases)+len(wire):,} lexical decisions + 48 randomized 3-policy inventories, boundary cases, framing rejection and stock Git")


def timings(argv):
    req = group([b"main", b"feature/finish"]) + group([b"feature"])
    result = []
    for i in range(33):
        start = time.perf_counter()
        assert driver(argv, req, 1, b"I") == b"\1"
        if i > 2:
            result.append((time.perf_counter()-start)*1000)
    result.sort()
    print(f"Direct worker start + small inventory total: p50 {statistics.median(result):.3f} ms; "
          f"p95 {result[28]:.3f} ms over {len(result)} calls")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--guest", type=Path, required=True)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--qemu", type=Path)
    args = parser.parse_args()
    subprocess.run([os.sys.executable,"-B",str(Path(__file__).resolve().parents[1]/"scripts/verify_public029.py"),str(args.base)],
                   check=True,stdout=subprocess.DEVNULL,timeout=10)
    import sys
    sys.path.insert(0,str(args.base.resolve(strict=True)))
    import forge_refs
    import forge_large_multi
    argv = ([str(args.qemu.resolve(strict=True))] if args.qemu else []) + [str(args.guest.resolve(strict=True))]
    run(argv, forge_refs, forge_large_multi)
    timings(argv)


if __name__=="__main__":
    main()
