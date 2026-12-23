# SPDX-License-Identifier: MIT
"""Reusable ordinary Git FF contract. Loopback and disposable fixtures only."""
from __future__ import annotations

from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import os
import re
import secrets
import stat
import subprocess as sp
from threading import Barrier
from urllib.parse import urlsplit

REF = "refs/heads/main"
ORIGIN_REF = "refs/remotes/origin/main"
EXPECTED = (
    "boot tip visible to independent read PAT",
    "read PAT cannot advance",
    "ordinary fast-forward 1: unknown at boot",
    "ordinary fast-forward 2: unknown at boot",
    "ordinary fast-forward 3: unknown at boot",
    "same-tip push reports up to date; separate network confirmation",
    "non-fast-forward force cannot roll back published main",
    "delete cannot remove published main",
    "distinct concurrent writers: exactly one sibling published",
    "loser fetches/rebases and publishes fresh fast-forward",
    "revoked writer cannot publish or read; retained head unchanged",
    "independent authorized writer can publish the same future commit",
    "historical content and all agreed ref/tip checks from stock clone and fetch",
    "strict stock fsck on service and clean/fetched checkouts",
)


def need(ok, label):
    if not ok:
        raise AssertionError(label)


def oid(raw):
    text = raw.decode("ascii").strip()
    need(re.fullmatch("[0-9a-f]{40}", text) is not None, "Invalid stock Git OID")
    return text


class Stock:
    """No caller env, remote config or credentials in argv, logs, URL or files."""
    def __init__(self, home, ca=None, secrets_to_hide=()):
        home.mkdir(mode=0o700)
        empty = home / "empty-template"
        empty.mkdir(mode=0o700)
        self.base = {
            "PATH": os.environ["PATH"], "LC_ALL": "C", "HOME": str(home),
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0", "GIT_TEMPLATE_DIR": str(empty),
            "GIT_ALLOW_PROTOCOL": "http:https", "GIT_AUTHOR_NAME": "Synthetic Fixture",
            "GIT_COMMITTER_NAME": "Synthetic Fixture",
            "GIT_AUTHOR_EMAIL": "synthetic@localhost",
            "GIT_COMMITTER_EMAIL": "synthetic@localhost",
            "GIT_AUTHOR_DATE": "2026-01-01T00:00:00+00:00",
            "GIT_COMMITTER_DATE": "2026-01-01T00:00:00+00:00",
        }
        if ca is not None:
            self.base["GIT_SSL_CAINFO"] = str(Path(ca).resolve(strict=True))
        self.hidden = {
            account[1].encode() for account in secrets_to_hide
        } | {
            self._header(account).encode().split()[-1] for account in secrets_to_hide
        }

    @staticmethod
    def _header(account):
        return "Authorization: Basic " + b64encode(":".join(account).encode()).decode()

    def clean(self, value):
        need(not any(s in value for s in self.hidden) and
             re.search(rb"rvp_[A-Za-z0-9_-]{43}", value) is None, "Unexpected credential in fixture diagnostics")

    def git(self, cwd, *args, account=None, ok=True):
        env = dict(self.base)
        if account is not None:
            env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader",
                       GIT_CONFIG_VALUE_0=self._header(account))
        call = ["git", "-C", str(cwd), "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "http.followRedirects=false", *args]
        result = sp.run(call, env=env, stdin=sp.DEVNULL, stdout=sp.PIPE,
                        stderr=sp.PIPE, timeout=35)
        self.clean(result.stdout)
        self.clean(result.stderr)
        if ok:
            need(result.returncode == 0, f"stock {args[0]} returned {result.returncode}")
        return result

    def rev(self, cwd, ref):
        return oid(self.git(cwd, "rev-parse", ref).stdout)


def initial_fixture(base):
    """Create only the initial commit, before the provider starts its service."""
    git = Stock(base / "initial-git-home")
    work = base / "initial-source"
    work.mkdir(mode=0o700)
    git.git(work, "init", "-q", "-b", "main", "--object-format=sha1")
    (work / "README.md").write_bytes(b"Reusable ordinary Git smoke, initial synthetic revision\n")
    git.git(work, "add", "README.md")
    git.git(work, "commit", "-qm", "synthetic initial")
    return work, git.rev(work, "HEAD")


def checked_loopback(url, ca):
    p = urlsplit(url)
    need(p.hostname == "127.0.0.1" and p.netloc == f"127.0.0.1:{p.port}"
         and p.port is not None and 1024 < p.port <= 65535
         and p.scheme in ("https", "http") and not p.query and not p.fragment
         and re.fullmatch(r"/git/[a-z0-9-]{1,60}\.git", p.path) is not None,
         "Only an exact ephemeral loopback Git fixture URL may be used")
    need(p.scheme != "https" or ca is not None, "Fixture HTTPS requires its explicit local CA")


def exercise(workdir, seed_worktree, bare_repo, loopback_url, reader, writer_a, writer_b,
             revoke_a, ca=None, *, after_phase=lambda unused: None):
    """Must be invoked after listener is ready; never seeds or directly writes bare_repo.

    Provider must have staged only the initial commit; gives three distinct
    explicitly approved synthetic Basic PAT actors. revoke_a() actually
    revokes the first writer on the running fixture. The callback receives
    fixed public phase labels for optional infrastructure measurements.
    """
    checked_loopback(loopback_url, ca)
    need(len({reader[0],writer_a[0],writer_b[0]}) == 3, "Distinct fixture actors required")
    need(len({reader[1],writer_a[1],writer_b[1]}) == 3 and
         all(re.fullmatch("rvp_[A-Za-z0-9_-]{43}", a[1]) for a in (reader,writer_a,writer_b)),
         "Independent synthetic PATs required")
    root = workdir.resolve(strict=True)
    status = root.stat()
    need(root == workdir.absolute() and status.st_uid==os.geteuid() and
         stat.S_IMODE(status.st_mode)==0o700, "Fresh owned private workdir required")
    for child in (seed_worktree,bare_repo):
        pinned = child.resolve(strict=True)
        need(pinned == child.absolute() and pinned.is_relative_to(root) and pinned != root and
             pinned.is_dir() and pinned.stat().st_uid==os.geteuid(),
             "Each repository must be a canonical child of the private fixture root")
    git = Stock(workdir / "fixture-client-home", ca, (reader,writer_a,writer_b))
    original = git.rev(seed_worktree, "HEAD")
    checks = []
    samples = {}
    sequence = []

    def mark(label, ok):
        need(ok, label)
        checks.append(label)

    def disk_heads():
        rows = git.git(bare_repo, "for-each-ref", "--format=%(objectname) %(refname)", "refs").stdout
        return rows.decode("ascii").splitlines()

    def remote(actor=reader, *, ok=True):
        result = git.git(workdir, "ls-remote", "--refs", loopback_url, account=actor, ok=ok)
        return result.returncode, result.stdout.decode("ascii").splitlines()

    def both(want):
        return disk_heads() == [f"{want} {REF}"] and remote() == (0,[f"{want}\t{REF}"])

    def has(cwd, item):
        return git.git(cwd, "cat-file", "-e", item, ok=False).returncode == 0

    def push(cwd, src, actor, prefix=""):
        return git.git(cwd, "push", "--porcelain", loopback_url, prefix+src+":"+REF,
                       account=actor, ok=False)

    def commit(cwd, name, number):
        # Fresh entropy is synthetic content, never an auth token. This is
        # called only after service startup; no precomputed pair can pass.
        payload = b"ordinary stock fixture\x00" + bytes([number]) + secrets.token_bytes(4096)
        (cwd / name).write_bytes(payload)
        git.git(cwd, "add", name)
        git.git(cwd, "commit", "-qm", "synthetic revision " + str(number))
        tip = git.rev(cwd, "HEAD")
        need(not has(bare_repo, tip), "future commit unexpectedly already in serving repo")
        return tip, payload

    mark(EXPECTED[0], both(original))
    after_phase("initial")
    tip_before = original
    for step, account in enumerate((writer_a, writer_b, writer_a), start=1):
        tip, payload = commit(seed_worktree, "model.bin", step)
        need(git.rev(seed_worktree, tip+"^") == tip_before, "Ordinary commits must be successive FF")
        if step == 1:
            mark(EXPECTED[1], push(seed_worktree, tip, reader).returncode != 0 and
                 both(tip_before) and not has(bare_repo,tip))
            after_phase("reader-refused")
        mark(EXPECTED[1+step], push(seed_worktree, tip, account).returncode == 0 and both(tip))
        need(git.git(bare_repo,"show",tip+":model.bin").stdout == payload, "Wrong server file bytes")
        sequence.append(tip)
        samples[tip] = payload
        tip_before = tip
        after_phase("ff-"+str(step))
    last = sequence[-1]

    result = push(seed_worktree, last, writer_a)
    mark(EXPECTED[5], result.returncode == 0 and b"[up to date]" in result.stdout and both(last))
    after_phase("same-tip-confirmation")
    mark(EXPECTED[6], push(seed_worktree, original, writer_b, "+").returncode != 0 and both(last))
    after_phase("force-refused")
    mark(EXPECTED[7], push(seed_worktree, "", writer_b).returncode != 0 and both(last))
    after_phase("delete-refused")

    sides = (workdir / "race-first", workdir / "race-second")
    candidate = []
    for side,name,i in zip(sides,("alpha.bin","beta.bin"),(4,5),strict=True):
        git.git(workdir, "clone", "-q", loopback_url, str(side), account=reader)
        need(git.rev(side,"HEAD") == last, "Independent racing writer must start from same published tip")
        cid,data = commit(side,name,i)
        need(git.rev(side,cid+"^")==last, "Race siblings must share precisely one immediate parent")
        candidate.append((cid,name,data))
    after_phase("race-setup")

    gate = Barrier(2, timeout=10)
    def launch(i):
        gate.wait()
        return push(sides[i], candidate[i][0], (writer_a,writer_b)[i]).returncode == 0
    with ThreadPoolExecutor(max_workers=2) as pool:
        ok = list(pool.map(launch,(0,1)))
    need(sum(ok)==1, "Expected exactly one sibling update")
    published=candidate[ok.index(True)][0]
    mark(EXPECTED[8], both(published))
    after_phase("race")
    loser=ok.index(False)
    side=sides[loser]
    git.git(side,"fetch","-q","origin",account=reader)
    need(git.rev(side,ORIGIN_REF)==published, "Loser fetch did not see actual winner")
    git.git(side,"rebase","-q",ORIGIN_REF)
    recovered=git.rev(side,"HEAD")
    need(recovered not in (published,candidate[loser][0]) and
         git.rev(side,recovered+"^")==published and not has(bare_repo,recovered),
         "Retry must be a newly created, clean FF")
    mark(EXPECTED[9], push(side,recovered,(writer_a,writer_b)[loser]).returncode == 0 and both(recovered))
    after_phase("rebased-loser")

    final_tip, final_bytes = commit(side,"final.bin",6)
    need(git.rev(side,final_tip+"^")==recovered, "Revocation fixture must propose a normal FF")
    revoke_a()
    denied_status, denied_refs = remote(writer_a,ok=False)
    mark(EXPECTED[10], push(side,final_tip,writer_a).returncode != 0 and denied_status != 0
         and not denied_refs and both(recovered) and not has(bare_repo,final_tip))
    after_phase("revoked-refused")

    # A clean client starts behind the last legitimate publication.
    clean=workdir/"clean-reader"
    git.git(workdir,"clone","-q",loopback_url,str(clean),account=reader)
    need(git.rev(clean,"HEAD")==recovered,"Reader lost already published work on revoke")
    mark(EXPECTED[11], push(side,final_tip,writer_b).returncode == 0 and both(final_tip))
    after_phase("second-writer")
    git.git(clean,"fetch","-q","origin",account=reader)
    after=workdir/"fresh-reader"
    git.git(workdir,"clone","-q",loopback_url,str(after),account=reader)
    for client in (clean,after):
        need(git.rev(client,ORIGIN_REF)==final_tip,"Reader's stock remote tip differs")
        for commit_id,payload in samples.items():
            need(git.git(client,"show",commit_id+":model.bin").stdout==payload,"Lost historical bytes")
        for _,name,payload in candidate:
            need(git.git(client,"show",final_tip+":"+name).stdout==payload,"Lost independently written bytes")
        need(git.git(client,"show",final_tip+":final.bin").stdout==final_bytes,"Wrong final binary contents")
        need(git.git(client,"rev-list","--count",final_tip).stdout.strip()==b"7",
             "History must contain initial, three successive revisions, winner, rebase, and final")
    mark(EXPECTED[12], git.rev(after,"HEAD")==final_tip)
    for repo in (bare_repo,clean,after):
        git.git(repo,"fsck","--strict","--full","--no-dangling")
    mark(EXPECTED[13], True)
    after_phase("readback")
    return {
        "passed": checks, "checks": len(checks), "stock_git": git.git(workdir,"version").stdout.decode().strip(),
        "boot_ref": original, "three_ff_refs": sequence, "first_published_race_ref": published,
        "rebased_ref": recovered, "final_ref": final_tip,
        "final_bin_sha256_of_synthetic_bytes": sha256(final_bytes).hexdigest(),
        "scope": "ordinary single-main; no hidden redirects, exactly two distinct writer PATs",
    }


def comparable(report):
    """OIDs/winner vary by design; compare only strict functional contracts."""
    return (report["checks"], tuple(report["passed"]))
