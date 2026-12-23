"""Private 0.23 Large Git first import, real stock Git and Nginx over loopback TLS.

  python3 -B test_large_git023.py --work-root /path/to/disk
  python3 -B test_large_git023.py --work-root /path/to/disk --qemu /path/to/qemu-x86_64

Disposable TLS, synthetic C# postprocessor-style sources and ephemeral accounts.
No live service, production credentials, custom Git packet, LFS, or repack flags.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import tempfile

from forge_auth import Store
from test_forge_roundtrip import require
from test_large_git014 import (HERE, MIB, Redactor, StockGit, _filesystem_type,
                               _qemu_checkout, _sha, certpair, serve)
from test_large_git015 import _login, _post
from test_large_git016 import _capture, _repo, _text
from test_large_git017 import MAIN, _objects, _ref, _remote
from test_large_git019 import _inventory
from test_large_git020 import VolumeMeter, _commit, _durable, _header


ACTIVE = "synthetic-cnc-post"
EXACT = "exact-512-import"
OVER = "over-513-import"
CLASSIC = "classic-import-control"
ORDINARY = "ordinary-import-control"
PAUSED = "not-yet-imported"
SIBLING = "private-sibling"
CORE = "Postprocessor.csproj"
BASE_FLAGS = dict(delta_enabled=True, branch_enabled=True, history_enabled=True)
LIMIT = 512


def _lookup(root, slug):
    return root / "repos" / (slug + ".git")


def _versioned_project(client, work, name, count, *, grouped):
    src = _repo(client, work / name)
    _text(src, CORE,
          '<Project Sdk="Microsoft.NET.Sdk">\n'
          '  <PropertyGroup>\n'
          '    <TargetFramework>net8.0</TargetFramework>\n'
          '    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n'
          '    <Nullable>enable</Nullable>\n'
          '  </PropertyGroup>\n'
          '</Project>\n')
    _text(src, ".gitignore", "bin/\nobj/\n.vs/\n")
    _text(src, "README.md",
          "# Synthetic CNC postprocessor\n\n"
          "Independent C# fixture for repository import acceptance.\n"
          "Contains inert formatting helpers and does not control any machine.\n")
    _text(src, "Postprocessor.cs",
          "namespace ImportFixture;\n\n"
          "public static class Postprocessor\n"
          "{\n"
          "    public static string Description => \"Synthetic formatting only\";\n"
          "}\n")
    for number in range(count):
        family = f"Section{number // 32:02d}" if grouped else "Fixtures"
        _text(src, f"src/{family}/Fixture{number:03d}.cs",
              f"namespace ImportFixture.{family};\n\n"
              f"public static class Fixture{number:03d}\n"
              "{\n"
              f"    public const int FixtureId = {number};\n"
              f"    public const int NeutralValue = {(number * 65537 + 23) % 1000003};\n"
              f"    public const string Label = \"Synthetic test setup {family}/{number:03d}\";\n"
              "    public static string Describe() => Label;\n"
              "}\n")
    tip = _commit(client, src, f"Import {count} C# fixture classes", 23000 + count)
    return src, tip


def _stock_index(client, work, archive, name, expected, *, baseline=None):
    """Independently verify every actual PACK OID with installed Git, not app code."""
    check = _repo(client, work / (name + "-pack-oracle"))
    if baseline:
        src, previous = baseline
        client.cmd(check, "fetch", "--no-tags", str(src), previous)
    arguments = ["git", "index-pack", "--stdin", "--strict"]
    if baseline:
        arguments.append("--fix-thin")
    with archive.open("rb") as stream:
        call = sp.run(arguments, cwd=check, env=client.env, stdin=stream, stdout=sp.PIPE,
                      stderr=sp.PIPE, check=False, timeout=100)
    client.redact.check(call.stdout)
    client.redact.check(call.stderr)
    require(call.returncode == 0, "Stock Git did not independently verify the captured ordinary import PACK")
    indexes = sorted((check / ".git" / "objects" / "pack").glob("*.idx"))
    require(len(indexes) == 1, "The fixture must index exactly one captured ordinary stock PACK")
    listed = client.cmd(check, "verify-pack", "-v", str(indexes[0])).stdout.splitlines()
    actual = {}
    deltas = 0
    for line in listed:
        cols = line.split()
        if len(cols) < 5 or len(cols[0]) != 40:
            continue
        actual[cols[0]] = (cols[1].decode("ascii"), int(cols[2]))
        deltas += len(cols) == 7
    # verify-pack presents delta instruction lengths (not reconstructed
    # bytes) for some Git versions; separately read each object by Git OID.
    require(actual.keys() == expected.keys(), "Captured stock import PACK objects differ from independent graph")
    for oid in actual:
        if actual[oid] != expected[oid]:
            want_kind, want_size = expected[oid]
            got_size = client.cmd(check, "cat-file", "-s", oid.decode()).stdout
            require(actual[oid][0] == want_kind and int(got_size) == want_size,
                    "Imported object type/decoded size differs from Git's independent graph")
    return {"by_type": dict(Counter(kind for kind, _ in expected.values())), "delta_objects": deltas}


def _push(client, work, edge, source, who, slug, name, *, accept, objects=None, post_http=200):
    before = len(edge.access_rows())
    with _capture(client, work, name) as archive:
        with VolumeMeter(edge) as sample:
            proc = client.cmd(source, "push", edge.url(slug), "HEAD:" + MAIN, account=who, allowed=None)
    rows = [r.decode("ascii") for r in edge.access_rows()[before:] if f"/git/{slug}.git/".encode() in r]
    hints = [s for s in ("400", "401", "403", "404", "413", "500", "503", "entry-count",
                       "unpack", "rejected", "authentication", "RPC failed") if s.encode() in proc.stderr]
    require((proc.returncode == 0) is accept,
            f"Stock Git {name}: exit {proc.returncode} did not match expected outcome; {hints}; local edge {rows}")
    result = {"accepted": accept, "elapsed_s": sample.result["elapsed_s"], "resources": sample.result}
    if post_http is not None:
        result["http"] = edge.assert_access(before, "POST", slug, "git-receive-pack", post_http)
    if objects is not None:
        require(archive.is_file(), f"{name}: stock Git generated no actual PACK")
        result["pack"] = _header(archive)
        require(result["pack"]["objects"] == objects, f"{name}: actual stock incoming count differs from the intended limit")
    elif not accept and post_http is None:
        # Authentication is exercised on the advertisement. No PACK should
        # be needed when stock Git receives a refusal before negotiation.
        require(not archive.exists(), f"{name}: stock client created a PACK before the expected access refusal")
        result["advertisement_statuses"] = [int(row.split()[2]) for row in rows if row.startswith("GET ")]
        require(result["advertisement_statuses"] and result["advertisement_statuses"][-1] in (401, 403, 404),
                f"{name}: intended identity/ref-scope failure was not observed on HTTPS")
    return archive, result


def _fingerprint(client, src, tip):
    tree = client.cmd(src, "ls-tree", "-r", "-z", "--full-tree", tip).stdout
    files, csharp_oids = {}, set()
    for entry in tree.split(b"\x00"):
        if not entry:
            continue
        meta, raw = entry.split(b"\t", 1)
        mode, kind, oid = meta.split()
        path = raw.decode("utf-8")
        require(path not in files and mode == b"100644" and kind == b"blob", "Expected ordinary C# source fixture")
        files[path] = (oid, _sha(src / path))
        if path.endswith(".cs"):
            csharp_oids.add(oid)
    require(CORE in files and len(csharp_oids) == sum(path.endswith(".cs") for path in files),
            "Fixture is not a real project with distinct C# blob contents")
    require(not any(".gitattributes" in path for path in files), "Fixture unexpectedly configures LFS")
    return tree, files, len(csharp_oids)


def _clone(client, work, edge, viewer, slug, label, tip, src, objects):
    out = work / label
    offset = len(edge.access_rows())
    with VolumeMeter(edge) as sample:
        client.cmd(work, "clone", edge.url(slug), label, account=viewer)
    stats = sample.result
    stats["http"] = edge.assert_access(offset, "POST", slug, "git-upload-pack", 200)
    tree, files, cs_count = _fingerprint(client, src, tip)
    require(_ref(client, out, MAIN) == tip and _objects(client, out, tip) == objects and
            client.cmd(out, "ls-tree", "-r", "-z", "--full-tree", tip).stdout == tree,
            "Stock HTTPS clone lost a ref, path, mode or validated object")
    require(client.cmd(out, "symbolic-ref", "HEAD").stdout == b"refs/heads/main\n" and
            client.cmd(out, "ls-files", "-z").stdout.split(b"\x00")[:-1] == [
                path.encode("utf-8") for path in files
            ], "Expected ordinary checkout of the entire project; no checkout exclusions")
    for path, (_, digest) in files.items():
        require(_sha(out / path) == digest, f"Stock HTTPS clone changed the ordinary file {path}")
    client.cmd(out, "fsck", "--strict")
    stats.update({"files": len(files), "distinct_csharp_blobs": cs_count,
                  "unique_objects": len(objects), "strict_fsck": True})
    return stats


def _missing(client, work, edge, account, slug):
    result = client.cmd(work, "ls-remote", "--refs", edge.url(slug), account=account, allowed=None)
    require(result.returncode != 0 and not result.stdout, "Unauthorized Git discovery exposed private refs")


def _attempt_snapshot(edge, root, client, work, who, slug, tip):
    repo = _lookup(root, slug)
    expect = {} if tip is None else {MAIN: tip}
    require(_remote(client, work, edge, who, slug) == expect, "Unexpected ordinary Git ref before attempted write")
    return _inventory(repo)


def _after_snapshot(edge, root, client, work, who, slug, tip, expected):
    require(_attempt_snapshot(edge, root, client, work, who, slug, tip) == expected,
            "Rejected stock Git updated on-disk files or ref(s)")


def _setup(edge, store, redaction, owner, writer, viewer, outsider):
    admin = _login(edge, redaction, owner)
    for slug in (ACTIVE, EXACT, OVER, CLASSIC, ORDINARY, PAUSED, SIBLING):
        _post(edge, "/repos", *admin, slug=slug)
        if slug != ORDINARY:
            _post(edge, "/stream/enable", *admin, slug=slug)
        if slug in (ACTIVE, EXACT, OVER, PAUSED):
            _post(edge, "/large/history/enable", *admin, slug=slug, confirm="extended")
    for person, role in ((writer, "writer"), (viewer, "reader"), (outsider, "reader")):
        _post(edge, "/users", *admin, username=person[0], password=person[1], role=role)
    for person, slug, level in ((writer, ACTIVE, "contributor"), (viewer, ACTIVE, "viewer"),
                                (viewer, EXACT, "viewer"), (outsider, SIBLING, "viewer")):
        _post(edge, "/access", *admin, slug=slug, username=person[0], level=level)
    sessions = {"owner": admin, "writer": _login(edge, redaction, writer),
                "viewer": _login(edge, redaction, viewer),
                "outsider": _login(edge, redaction, outsider)}
    ids, accounts = {}, {}
    for key, person, slug, scope in (
        ("read", viewer, ACTIVE, "read"), ("write", writer, ACTIVE, "write"),
        ("read_writer", writer, ACTIVE, "read"), ("sibling", outsider, SIBLING, "read"),
    ):
        ids[key], raw = store.issue_pat(person[0], slug, scope, 1, f"Independent {key} fixture PAT")
        accounts[key] = (person[0], raw)
        redaction.account(accounts[key])
    return sessions, ids, accounts


def run(work, app, nginx, *, thin_enabled=False):
    flags = {**BASE_FLAGS, 'thin_enabled': thin_enabled}
    root = work / "forge"
    root.mkdir(mode=0o700)
    owner, writer, viewer, outsider = ((name, secrets.token_urlsafe(27)) for name in
                                     ("fixture-owner", "fixture-writer", "fixture-viewer", "fixture-outsider"))
    redaction = Redactor()
    for person in (owner, writer, viewer, outsider):
        redaction.account(person)
    store = Store(root / "auth")
    store.bootstrap(*owner)
    cert, key = certpair(work)
    client = StockGit(work, cert, redaction)
    source, initial = _versioned_project(client, work, "initial-source", 384, grouped=True)
    # Flat fixture below src/Fixtures: 504 generated classes, root class plus
    # project/README/gitignore = 508 blobs; 3 trees + 1 commit = 512.
    at_limit, exact = _versioned_project(client, work, "limit-source", 504, grouped=False)
    beyond, over = _versioned_project(client, work, "oversize-source", 505, grouped=False)
    initial_graph = _objects(client, source, initial)
    exact_graph = _objects(client, at_limit, exact)
    over_graph = _objects(client, beyond, over)
    require(128 < len(initial_graph) < LIMIT and len(exact_graph) == LIMIT and
            len(over_graph) == LIMIT + 1, "Stock Git object count does not isolate first import limits")
    report = {"filesystem": _filesystem_type(work),
              "git": client.cmd(work, "--version").stdout.decode("ascii").strip(),
              "note": "non-concurrent elapsed wall time and sampled process-tree RSS on loopback disk, not CPU or SLA",
              "project_initial_oid": initial, "exact_limit_oid": exact, "stages": {},
              "delta_enabled": True, "thin_enabled": thin_enabled}
    stages = report["stages"]
    with serve(work / "enabled", root, app, nginx, cert, key, "branch",
               import_enabled=True, **flags) as edge:
        sessions, ids, pats = _setup(edge, store, redaction, owner, writer, viewer, outsider)
        sibling = _repo(client, work / "sibling-source")
        _text(sibling, "README.md", "Separate nonempty private Git project.\n")
        sibling_tip = _commit(client, sibling, "Independent sibling project", 23550)
        client.push(sibling, edge, owner, slug=SIBLING)
        require(_remote(client, work, edge, pats["sibling"], SIBLING) == {MAIN: sibling_tip},
                "A scoped read PAT must work in its own nonempty sibling")
        _missing(client, work, edge, pats["write"], SIBLING)
        for slug, role in ((ACTIVE, viewer), (SIBLING, outsider)):
            require(edge.call(f"/r/{slug}", cookie=sessions["viewer" if role == viewer else "outsider"][0]).status == 200,
                    "Authorized private session cannot view its registered project")
        require(edge.call(f"/r/{ACTIVE}", cookie=sessions["outsider"][0]).status == 404,
                "Unrelated genuine web session could see a private project")

        empty = _attempt_snapshot(edge, root, client, work, owner, ACTIVE, None)
        _, stages["read_only_pat_denied"] = _push(
            client, work, edge, source, pats["read_writer"], ACTIVE, "no-write-pat", accept=False, post_http=None)
        _after_snapshot(edge, root, client, work, owner, ACTIVE, None, empty)
        empty = _attempt_snapshot(edge, root, client, work, owner, CLASSIC, None)
        _, stages[CLASSIC] = _push(client, work, edge, source, owner, CLASSIC, CLASSIC, accept=False,
                                   objects=len(initial_graph))
        _after_snapshot(edge, root, client, work, owner, CLASSIC, None, empty)
        # Ordinary (not Large) repos intentionally retain another legacy
        # transport and its limits, so this same small project already fits.
        _, stages[ORDINARY] = _push(client, work, edge, source, owner, ORDINARY, ORDINARY, accept=True,
                                    objects=len(initial_graph))
        require(_remote(client, work, edge, owner, ORDINARY) == {MAIN: initial},
                "New opt-in changed the existing ordinary Git path")

        archive, stages["initial_push"] = _push(client, work, edge, source, pats["write"], ACTIVE,
                                               "full-csharp-project", accept=True, objects=len(initial_graph))
        stages["initial_push"]["independent_stock_index"] = _stock_index(
            client, work, archive, "initial", initial_graph)
        require(_remote(client, work, edge, pats["read"], ACTIVE) == {MAIN: initial},
                "Authorized import did not set the exact first main")
        _missing(client, work, edge, pats["sibling"], ACTIVE)
        stages["initial_clone"] = _clone(client, work, edge, pats["read"], ACTIVE, "CSharpClone",
                                         initial, source, initial_graph)
        require(stages["initial_clone"]["distinct_csharp_blobs"] == 385,
                "Project did not retain the 384 distinct generated sources plus public API")

        archive, stages["at_512"] = _push(client, work, edge, at_limit, owner, EXACT,
                                          "first-exact-512", accept=True, objects=LIMIT)
        stages["at_512"]["independent_stock_index"] = _stock_index(client, work, archive, "limit", exact_graph)
        stages["clone_at_512"] = _clone(client, work, edge, viewer, EXACT, "LimitClone",
                                         exact, at_limit, exact_graph)
        empty = _attempt_snapshot(edge, root, client, work, owner, OVER, None)
        archive, stages["over_513"] = _push(client, work, edge, beyond, owner, OVER,
                                            "first-over-513", accept=False, objects=LIMIT + 1)
        stages["over_513"]["independent_stock_index"] = _stock_index(
            client, work, archive, "excess", over_graph)
        _after_snapshot(edge, root, client, work, owner, OVER, None, empty)

        # A normal empty stock commit adds only one real object. The initial
        # state stays at 512, so the 513-closure rule is independent of ingress.
        client.cmd(at_limit, "-c", "user.name=Forge Bulk Fixture", "-c",
                   "user.email=fixture@example.invalid", "commit", "--allow-empty", "-qm",
                   "Metadata only exceeds exact retained closure")
        next_tip = _ref(client, at_limit, MAIN)
        require(len(_objects(client, at_limit, next_tip)) == LIMIT + 1 and
                _ref(client, at_limit, next_tip + "^") == exact,
                "Small stock follow-up does not isolate the retained closure limit")
        stable = _attempt_snapshot(edge, root, client, work, owner, EXACT, exact)
        _, stages["closure_513"] = _push(client, work, edge, at_limit, owner, EXACT,
                                        "ordinary-further-commit", accept=False, objects=1)
        _after_snapshot(edge, root, client, work, owner, EXACT, exact, stable)

        # Once the project is seeded a normal small push/fetch must still work
        # with the same original SHA1 Git objects (no migration-tool checkout).
        _text(source, "src/Section00/Fixture000.cs",
              (source / "src/Section00/Fixture000.cs").read_text(encoding="utf-8")
              .replace("Synthetic test setup", "Ordinary local revision"))
        updated = _commit(client, source, "Ordinary small update after import", 24000)
        updated_graph = _objects(client, source, updated)
        require(LIMIT > len(updated_graph) > len(initial_graph), "Follow-up is not an ordinary retained edit")
        _, stages["normal_followup"] = _push(client, work, edge, source, pats["write"], ACTIVE,
                                             "normal-small-update", accept=True,
                                             objects=len(updated_graph.keys() - initial_graph.keys()))
        existing = work / "CSharpClone"
        with VolumeMeter(edge) as sample:
            client.cmd(existing, "fetch", "origin", account=pats["read"])
        stages["normal_fetch"] = sample.result
        client.cmd(existing, "merge", "--ff-only", "origin/main")
        require(_ref(client, existing, MAIN) == updated and
                _objects(client, existing, updated) == updated_graph and
                _sha(existing / "src/Section00/Fixture000.cs") == _sha(source / "src/Section00/Fixture000.cs"),
                "Stock Git fetch after initial import did not return ordinary exact new project")
        client.cmd(existing, "fsck", "--strict")

        require(store.revoke_pat(writer[0], ids["write"]), "Synthetic write PAT did not revoke")
        _missing(client, work, edge, pats["write"], ACTIVE)
        stable = _attempt_snapshot(edge, root, client, work, owner, ACTIVE, updated)
        _text(source, "README.md", "An unwritten fixture change after PAT revocation.\n")
        _commit(client, source, "Revoked writer may not update", 24001)
        _, stages["revoked_pat_denied"] = _push(
            client, work, edge, source, pats["write"], ACTIVE, "revoked-write-pat", accept=False, post_http=None)
        _after_snapshot(edge, root, client, work, owner, ACTIVE, updated, stable)
        require(_remote(client, work, edge, pats["read"], ACTIVE) == {MAIN: updated},
                "Revoking one private PAT unexpectedly changed independent read authorization")
        report["durable_project"] = _durable(_lookup(root, ACTIVE))
        report["durable_exact_512"] = _durable(_lookup(root, EXACT))
        edge.assert_clean(redaction)

    # Reuse actual old on-disk bytes. Global import gate disappears without
    # modifying Extended storage, and fresh Extended imports stay at v0.22's
    # lower incoming budget. Existing repositories must still be readable.
    with serve(work / "disabled", root, app, nginx, cert, key, "branch", **flags) as edge:
        statements = {ACTIVE: updated, EXACT: exact}
        for slug, claimed_tip in statements.items():
            repo = _lookup(root, slug)
            stable = _inventory(repo)
            require(_remote(client, work, edge, owner, slug) == {MAIN: claimed_tip},
                    "Feature-off settings made old compatible Git data unreadable")
            require(_inventory(repo) == stable, "Read with feature off changed repository contents")
        stages["disabled_clone_exact_512"] = _clone(client, work, edge, viewer, EXACT, "DisabledLimitClone",
                                                      exact, work / "LimitClone", exact_graph)
        client.cmd(source, "reset", "--hard", initial)
        empty = _attempt_snapshot(edge, root, client, work, owner, PAUSED, None)
        archive, stages["extended_flag_off"] = _push(client, work, edge, source, owner, PAUSED,
                                                     "same-first-import-flag-off", accept=False,
                                                     objects=len(initial_graph))
        stages["extended_flag_off"]["independent_stock_index"] = _stock_index(
            client, work, archive, "extended-off", initial_graph)
        _after_snapshot(edge, root, client, work, owner, PAUSED, None, empty)
        edge.assert_clean(redaction)
    for slug in (ACTIVE, EXACT, ORDINARY, SIBLING):
        client.cmd(work, "--git-dir", str(_lookup(root, slug)), "fsck", "--strict")
    report["exact_initial_and_retained_git_513_refusals"] = True
    report["unchanged_refs_and_files_after_policy_failures"] = True
    report["private_members_scope_revocation_and_off"] = True
    report["installed_bare_git_fsck"] = True
    print("PASS actual stock Git behind isolated Nginx TLS: ≥384 C# files, exact before/after clone/fetch and fsck")
    print("PASS actual stock PACK 512 accepted / 513 refused; 1-object push giving 513 closure refused")
    print("PASS ordinary unaffected, Large classic/flag-off denial; scoped viewer/outsider and revoked writer; refs/files unchanged")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get(
        "RV_TEST_NGINX", "/usr/sbin/nginx")))
    parser.add_argument("--work-root", type=Path)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--thin", action="store_true", help="also enable optional external Git delta bases")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    measured = {name: _sha(HERE / name) for name in (
        "forge_server.py", "forge_large_http.py", "forge_large_delta.py", "forge_large_graph.py",
        "forge_large_multi.py", "forge_large_objects.py", "forge_history_profile.py", "forge_auth.py",
        "forge_catalogue.py", "forge_git.py", "pilot.py", "nginx-forge.conf", "nginx-stream014.conf",
        "rv-blobstream", "rv-deltastream", "rv-pack", "rv-indexpack",
    ) if (HERE / name).is_file()}
    with tempfile.TemporaryDirectory(prefix="rv-large-git023-", dir=args.work_root) as tmp:
        work = Path(tmp).resolve()
        target = _qemu_checkout(HERE, work / "app-guest", args.qemu.resolve(strict=True)) if args.qemu else HERE
        sys.path.insert(0, str(target))
        report = run(work, target, args.nginx.resolve(strict=True), thin_enabled=args.thin)
    require(all((HERE / name).is_file() and _sha(HERE / name) == digest
                for name, digest in measured.items()), "Selected production source changed during this test")
    report["execution"] = "x86-64 native guests via QEMU" if args.qemu else "native"
    report["selected_source_sha256"] = measured
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
