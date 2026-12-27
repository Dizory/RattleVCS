#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compare rv with stock Git over a disposable history, including a repack."""

import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile


NAMES = (
    "doc/read me", "doc/деталь 1.txt", "src/app.rs", "src/tests/t.rs",
    "src/v2/x", "src/test.xx", "текст/А.txt", "текст/Б.txt", "a", "src2/a", "file.ext",
)
SELECTORS = (
    (".",), ("src",), ("doc/",), ("src", "src/tests"),
    ("src/", "текст"), ("src/app.rs", "file.ext"), ("src/", "src2/", "a"),
)


def edit(repo: Path, rng: random.Random, step: int) -> None:
    for name in rng.sample(NAMES, 7):
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and rng.random() < 0.3:
            path.unlink()
        else:
            path.write_text(f"файл {name}\n{rng.randrange(23)}\nстрока {step}\n", encoding="utf-8")
            if rng.random() < 0.3:
                path.chmod(0o755)
    (repo / ".gitignore").write_bytes(b"*.tmp\n")
    (repo / "example.tmp").write_bytes(b"ignored")


def verify(binary: Path, root: Path) -> int:
    repo = root / "repo"
    repo.mkdir()
    # Do not inherit a user's index, repository, attributes or Git options.
    env = {k: os.environ[k] for k in ("PATH", "GIT_EXEC_PATH", "GIT_TEMPLATE_DIR", "LD_LIBRARY_PATH")
           if k in os.environ}
    env.update(
        HOME=str(root), LC_ALL="C.UTF-8", GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1",
        GIT_AUTHOR_NAME="CLI test", GIT_AUTHOR_EMAIL="cli@example.invalid",
        GIT_COMMITTER_NAME="CLI test", GIT_COMMITTER_EMAIL="cli@example.invalid",
    )
    # The reference index stays outside the worktree and never replaces rv's index.
    stock = {**env, "GIT_INDEX_FILE": str(root / "git-index")}

    def run(program, *args, environment=env):
        return subprocess.check_output(
            [program, *args], cwd=repo, env=environment, timeout=30,
        )

    comparisons = 0

    def compare(*args, reference=env):
        nonlocal comparisons
        if args[0] == "log":
            # Git can expand its abbreviated IDs on collisions. rv always uses seven digits.
            lines = run("git", "log", "--format=%H %s", *args[2:]).splitlines(keepends=True)
            expected = b"".join(row[:7] + row[40:] for row in lines)
        elif args[0] == "blame":
            expected = run("git", "blame", "--first-parent", "--no-renames", *args[1:])
        else:
            expected = run("git", *args, environment=reference)
        actual = run(binary, *args)
        if expected != actual:
            raise AssertionError(
                f"Step {step}, rv {args!r}\nGit {expected[:300]!r}\nrv  {actual[:300]!r}"
            )
        comparisons += 1

    run("git", "init", "-q", "--object-format=sha1", "-b", "main")
    rng = random.Random(277)
    for step in range(10):
        edit(repo, rng, step)
        if step:
            run("git", "read-tree", "HEAD", environment=stock)
        run("git", "add", "-A", environment=stock)
        run(binary, "add", "-A" if step % 2 else ".")
        compare("ls-files", "--stage", "-z", reference=stock)
        compare("diff", "--cached", "--name-status", "--no-renames", "-z", reference=stock)
        # Check the index independently of the files still on disk.
        compare("grep", "-FIlz", "--cached", "файл", reference=stock)
        if step:
            compare("grep", "-FInz", "строка", "HEAD")
        run(binary, "commit", "-m", f"Коммит {step}")
        compare("grep", "-FIn", "строка")
        compare("grep", "-FIcz", "файл", "HEAD")
        compare("grep", "-FIl", "-e", "строка", "HEAD", "--", "src", "doc", "текст")
        for path in sorted(p for p in NAMES if (repo / p).is_file()):
            compare("blame", "--line-porcelain", "HEAD", "--", path)
            compare("blame", "--line-porcelain", "-L", "2,3", "HEAD", "--", path)
        for paths in SELECTORS:
            for flags in (("-r", "--long"), ("-r", "-t"), ("--name-only",)):
                compare("ls-tree", "-z", *flags, "HEAD", "--", *paths)
            compare("ls-files", "--stage", "-z", "--", *paths)
            compare("log", "--oneline", "-n", "3", "HEAD", "--", *paths)
            if step:
                for output in ("--name-status", "--numstat"):
                    compare("diff", "--no-renames", output, "-z", "HEAD~1", "HEAD", "--", *paths)
        if step == 4:
            run("git", "repack", "-ad")
            run("git", "prune-packed")
    run("git", "fsck", "--strict", "--no-dangling")
    return comparisons


if __name__ == "__main__":
    if len(sys.argv) != 2 or os.geteuid() == 0:
        raise SystemExit("Run as a non-root Linux user with the path to the rv binary.")
    with tempfile.TemporaryDirectory(prefix="rv-git-parity.") as scratch:
        count = verify(Path(sys.argv[1]).resolve(strict=True), Path(scratch))
        print(f"Native CLI matched stock Git in {count} comparisons over ten commits.")
