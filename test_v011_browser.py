"""Optional v0.11 Chromium + native Git acceptance on synthetic loopback HTTPS.

Run: python3 -B test_v011_browser.py --chromium /path/to/chromium
Use --screenshots /outside/the/release to capture synthetic repo/merge pages.
Requires stock Git with merge-tree --write-tree, OpenSSL, and Python Playwright.
The mobile profile emulates viewport and touch; no live service is contacted.
"""
import argparse
import base64
import hashlib
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import tempfile
from urllib.parse import urlencode

from forge_auth import Store
from test_forge_roundtrip import commit, git
from test_login_browser import fixture, require_no_overflow, within_origin
from test_v010_browser import CONTRIBUTOR, OTHER, OUTSIDER, SLUG, VIEWER, grant, merge_form, pull_url
from test_v09_browser import login, post, screenshot


RULES = (
    b"clearance=25\naxis=A\ntravel=Z+\nfixture=001\nspeed=medium\n"
    b"feed=normal\nunit=mm\nplane=XY\nprogram=test\ncoolant=off\n"
)
MAIN_RULES = RULES.replace(b"clearance=25", b"clearance=40")
SOURCE_RULES = RULES.replace(b"coolant=off", b"coolant=mist")
MERGED_RULES = MAIN_RULES.replace(b"coolant=off", b"coolant=mist")
CONFLICT_RULES = RULES.replace(b"clearance=25", b"clearance=60")
RESOLVED_RULES = MERGED_RULES.replace(b"clearance=40", b"clearance=60")
PAYLOAD = b"Synthetic fixture for RattleVCS 0.11.\n"
CLEAN_TITLE = "Слияние независимых правок"
CONFLICT_TITLE = "Ручное разрешение конфликта"
STALE_TITLE = "Сравнение изменённой ветки"


def _repo_url(origin):
    return f"{origin}/git/{SLUG}.git"


def _site(page, origin, expect, slug):
    assert page.goto(origin + "/").status == 200
    form = page.locator('form[action="/repos"]')
    page.locator(".create-repo > summary").click()
    form.locator('[name="slug"]').fill(slug)
    post(page, origin, "/repos", form.locator('button[type="submit"]'))
    expect(page.get_by_role("heading", name=slug, exact=True)).to_be_visible()


def _git_tls(cwd, cert, *args, account):
    return git(cwd, "-c", f"http.sslCAInfo={cert}", *args, account=account)


def _push(cwd, origin, cert, account, branch):
    _git_tls(cwd, cert, "push", _repo_url(origin), branch, account=account)


def _heads(cwd, origin, cert, account):
    rows = _git_tls(cwd, cert, "ls-remote", "--heads", _repo_url(origin), account=account)
    result = {}
    for line in rows.splitlines():
        commit_oid, ref = line.split()
        assert re.fullmatch(rb"[0-9a-f]{40}", commit_oid)
        assert ref.startswith(b"refs/heads/")
        result[ref.decode().removeprefix("refs/heads/")] = commit_oid
    return result


def _stock_merge_tree(repo, first, second, *, conflict=False):
    # This stock command only examines synthetic commits in the disposable
    # local client. It is an independent tree oracle, never the Forge backend.
    env = {name: value for name, value in os.environ.items()
           if not name.startswith(("GIT_", "CURL_")) and not name.upper().endswith("_PROXY")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, LC_ALL="C")
    check = subprocess.run(["git", "merge-tree", "--write-tree", first.decode(), second.decode()],
                           cwd=repo, env=env, capture_output=True, timeout=30)
    assert check.returncode == int(conflict), "Stock Git did not give the expected clean/conflicting result"
    if conflict:
        assert b"CONFLICT" in check.stdout and b"rules.nc" in check.stdout, "Stock Git did not flag the expected path"
    else:
        first_line = check.stdout.splitlines()[0]
        assert re.fullmatch(rb"[0-9a-f]{40}", first_line), "Stock Git did not return a comparison tree"
        return first_line


def _branch_names(flat):
    return ({role: "qa-" + role for role in ("clean", "conflict", "stale")} if flat else
            {"clean": "feature/clean-retract", "conflict": "feature/manual-conflict", "stale": "qa/moving-source"})


def _check_theme(page, *, dark):
    metrics = page.evaluate("""async () => {
        await document.fonts.ready;
        const sans = '16px "Forge Instrument Sans"', mono = '16px "Forge Instrument Mono"';
        const [sansFaces, monoFaces] = await Promise.all([
            document.fonts.load(sans, "Код"), document.fonts.load(mono, "G00 Z25"),
        ]);
        const body = getComputedStyle(document.querySelector(".gh-app"));
        const box = getComputedStyle(document.querySelector(".global-search input"));
        const rgb = value => value.match(/[0-9.]+/g).slice(0, 3).map(Number);
        const lum = value => rgb(value).map(v => {
            v /= 255;
            return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
        }).reduce((sum, value, i) => sum + value * [0.2126, 0.7152, 0.0722][i], 0);
        const contrast = (a, b) => {
            const x = lum(a), y = lum(b);
            return (Math.max(x,y) + 0.05) / (Math.min(x,y) + 0.05);
        };
        return {
            sans: sansFaces.length > 0 && document.fonts.check(sans, "Код"),
            mono: monoFaces.length > 0 && document.fonts.check(mono, "G00 Z25"),
            applied: body.fontFamily.includes("Forge Instrument Sans"),
            radius: parseFloat(box.borderTopLeftRadius),
            background: rgb(body.backgroundColor),
            pageContrast: contrast(body.color, body.backgroundColor),
            inputContrast: contrast(box.color, box.backgroundColor),
            borderContrast: contrast(box.borderTopColor, box.backgroundColor),
            dark: matchMedia("(prefers-color-scheme: dark)").matches,
        };
    }""")
    assert all(metrics[key] for key in ("sans", "mono", "applied")), "Local Forge UI fonts did not load"
    assert abs(metrics["radius"] - 7.2) < 0.1, "Expected the Forge search field radius"
    assert metrics["dark"] is dark
    backdrop = metrics["background"]
    assert backdrop == ([13, 17, 23] if dark else [255, 255, 255]), "Expected the Forge surface color"
    assert metrics["pageContrast"] >= 4.5 and metrics["inputContrast"] >= 4.5
    assert metrics["borderContrast"] >= 3, "Search input outline is too faint"
    return metrics


def _safe_capture(page, name, shots, suffix):
    require_no_overflow(page, name)
    assert not page.locator('input[type="password"], .token-secret').count(), "Refusing to capture credentials"
    if shots:
        page.evaluate("() => { document.activeElement?.blur(); window.scrollTo({top: 0, left: 0, behavior: 'instant'}); }")
    screenshot(page, shots, name + "-" + suffix)


def _check_browser_errors(pages):
    unexpected = [msg for msgs in pages.values() for msg in msgs
                  if not re.search(r"Failed to load resource: the server responded with a status of (403|404|409)\b", msg)]
    assert not unexpected, "Unexpected Chromium script or network errors in the acceptance flow"


def _profile(browser, tls, cert, work, name, options, expect, shots, flat):
    branches = _branch_names(flat)
    with fixture(work, tls) as (origin, owner_password, seen):
        passwords = {label: secrets.token_urlsafe(27) for label in (CONTRIBUTOR, VIEWER, OUTSIDER)}
        store = Store(work / "new" / "auth")
        for label, password in passwords.items():
            store.add_user(label, password, "writer" if label == CONTRIBUTOR else "reader")
        users = ("owner", CONTRIBUTOR, VIEWER, OUTSIDER)
        contexts = {label: within_origin(browser.new_context(**options), origin) for label in users}
        errors = {label: [] for label in users}
        try:
            pages = {label: context.new_page() for label, context in contexts.items()}
            for label, page in pages.items():
                page.on("pageerror", lambda exc, label=label: errors[label].append(str(exc)))
                page.on("console", lambda entry, label=label:
                        errors[label].append(entry.text) if entry.type == "error" else None)
            owner, contributor, viewer, outsider = (pages[label] for label in users)
            login(owner, origin, "owner", owner_password, expect)
            _site(owner, origin, expect, SLUG)
            grant(owner, origin, CONTRIBUTOR, "contributor")
            grant(owner, origin, VIEWER, "viewer")
            _site(owner, origin, expect, OTHER)
            grant(owner, origin, OUTSIDER, "viewer")
            for name_, page in ((CONTRIBUTOR, contributor), (VIEWER, viewer), (OUTSIDER, outsider)):
                login(page, origin, name_, passwords[name_], expect)

            source = work / "synthetic-client"
            source.mkdir(mode=0o700)
            account = "owner", owner_password
            reader = VIEWER, passwords[VIEWER]
            git(source, "init", "--object-format=sha1", "-b", "main", "-q")
            initial = commit(source, "rules.nc", RULES)
            stable = commit(source, "README.md", PAYLOAD)
            _push(source, origin, cert, account, "main")
            target = commit(source, "rules.nc", MAIN_RULES)
            _push(source, origin, cert, account, "main")
            git(source, "switch", "-c", branches["clean"], stable.decode())
            clean = commit(source, "rules.nc", SOURCE_RULES)
            _push(source, origin, cert, account, branches["clean"])
            assert initial != stable and target != clean
            expected = {"main": target, branches["clean"]: clean}
            assert _heads(source, origin, cert, account) == expected
            oracle_tree = _stock_merge_tree(source, target, clean)

            # The browser visits the real ref selector with a repository URL;
            # URL encoding, not branch text interpolation, carries its slash.
            query = urlencode({"branch": branches["clean"]})
            code_url = origin + f"/r/{SLUG}?" + query
            assert viewer.goto(code_url).status == 200
            assert SLUG in viewer.title()
            expect(viewer.get_by_role("link", name="rules.nc", exact=True)).to_be_visible()
            trigger = viewer.locator("#branch > summary")
            expect(trigger.locator("code")).to_have_text(branches["clean"])
            trigger.click()
            branch = viewer.locator('#branch a[aria-current="location"]')
            expect(branch).to_be_visible()
            expect(branch.locator("code")).to_have_text(branches["clean"])
            trigger.click()
            theme = _check_theme(viewer, dark=options["color_scheme"] == "dark")
            _safe_capture(viewer, name, shots, "repo-nested" if not flat else "repo-code")

            address = pull_url(contributor, expect, origin, branches["clean"], CLEAN_TITLE)
            assert CLEAN_TITLE in contributor.title()
            expect(contributor.locator("#pull-comparison-state")).to_have_text("Можно создать коммит слияния")
            form = merge_form(contributor, clean, target)
            assert viewer.goto(address).status == 200
            assert not viewer.locator("#pull-merge").count(), "A read-only account was offered merge"
            viewer_comment = viewer.locator("#pull-comment")
            viewer_comment.locator('[name="body"]').fill("Проверено на локальном синтетическом примере.")
            post(viewer, origin, "/pulls/comment", viewer_comment.locator('button[type="submit"]:not([formaction])'))
            expect(viewer.get_by_text("Проверено на локальном синтетическом примере.", exact=True)).to_be_visible()
            assert outsider.goto(origin + f"/r/{OTHER}/pulls").status == 200
            assert outsider.goto(address).status == 404
            assert outsider.goto(origin + f"/r/{SLUG}/pulls").status == 404
            assert SLUG not in outsider.locator("main").inner_text(), "Repo metadata leaked across ACL"

            # A previously rendered form cannot merge once write ACL is removed.
            assert owner.goto(origin + f"/r/{SLUG}/settings").status == 200
            grant(owner, origin, CONTRIBUTOR, "viewer")
            post(contributor, origin, "/pulls/merge", form.locator('button[type="submit"]'), 403)
            assert _heads(source, origin, cert, account) == expected
            assert owner.goto(origin + f"/r/{SLUG}/settings").status == 200
            grant(owner, origin, CONTRIBUTOR, "contributor")
            assert contributor.goto(address).status == 200
            expect(contributor.locator("#pull-comparison-state")).to_have_text("Можно создать коммит слияния")
            form = merge_form(contributor, clean, target)
            _safe_capture(contributor, name, shots, "clean-three-way-ready")
            post(contributor, origin, "/pulls/merge", form.locator('button[type="submit"]'))
            expect(contributor).to_have_url(address)
            expect(contributor.locator("#pull-state")).to_have_text("Слит")
            assert not contributor.locator("#pull-merge").count()
            remote = _heads(source, origin, cert, reader)
            merged = remote["main"]
            assert merged not in (target, clean)
            expected["main"] = merged
            assert remote == expected, "Successful 3-way changed a ref other than its requested target"
            assert merged.decode() in contributor.locator(".pull-merged-head").inner_text()
            _safe_capture(contributor, name, shots, "tree-merged")

            _git_tls(work, cert, "clone", _repo_url(origin), "oracle-clone", account=reader)
            clone = work / "oracle-clone"
            assert git(clone, "rev-list", "--parents", "-1", "HEAD").split() == [merged, target, clean], (
                "Generated commit parents are not exactly old target then source")
            assert git(clone, "rev-parse", "HEAD^{tree}") == oracle_tree, "Rattle tree differs from stock merge-tree"
            assert (clone / "rules.nc").read_bytes() == MERGED_RULES
            assert (clone / "README.md").read_bytes() == PAYLOAD
            assert git(clone, "rev-parse", f"refs/remotes/origin/{branches['clean']}") == clean
            git(clone, "fsck", "--strict")
            _git_tls(source, cert, "fetch", _repo_url(origin), "refs/heads/main:refs/remotes/fixture/main", account=reader)

            # Actual same-line conflict, independently confirmed by stock Git.
            git(source, "switch", "-c", branches["conflict"], stable.decode())
            conflict = commit(source, "rules.nc", CONFLICT_RULES)
            _push(source, origin, cert, account, branches["conflict"])
            expected[branches["conflict"]] = conflict
            _stock_merge_tree(source, merged, conflict, conflict=True)
            failed = pull_url(contributor, expect, origin, branches["conflict"], CONFLICT_TITLE)
            expect(contributor.locator("#pull-comparison-state")).to_have_text("Обнаружены конфликты")
            expect(contributor.locator(".conflict-list").get_by_text("rules.nc", exact=True)).to_be_visible()
            assert not contributor.locator("#pull-merge").count(), "Conflict offered unsafe automatic merge"
            assert _heads(source, origin, cert, account) == expected
            _safe_capture(contributor, name, shots, "manual-conflict")

            # Resolve locally using stock Git; do not make silent changes through
            # the stale web request or overwrite a branch.
            git(source, "-c", "user.name=Forge Test", "-c", "user.email=fixture@example.invalid",
                "merge", "--no-ff", merged.decode(), expect_failure=True)
            assert b"UU rules.nc" in git(source, "status", "--porcelain")
            manual_tip = commit(source, "rules.nc", RESOLVED_RULES)
            _push(source, origin, cert, account, branches["conflict"])
            expected[branches["conflict"]] = manual_tip
            assert contributor.goto(failed).status == 200
            expect(contributor.locator("#pull-comparison-state")).to_have_text("Сравнение устарело")
            assert not contributor.locator("#pull-merge").count()
            post(contributor, origin, "/pulls/close", contributor.locator('#pull-close button[type="submit"]'))
            expect(contributor.locator("#pull-state")).to_have_text("Закрыт")
            fresh = pull_url(contributor, expect, origin, branches["conflict"], "Конфликт исправлен локально")
            expect(contributor.locator("#pull-comparison-state")).to_have_text("Готов к слиянию")
            post(contributor, origin, "/pulls/merge", merge_form(contributor, manual_tip, merged).locator('button[type="submit"]'))
            expect(contributor).to_have_url(fresh)
            expect(contributor.locator("#pull-state")).to_have_text("Слит")
            expected["main"] = manual_tip
            assert _heads(source, origin, cert, account) == expected

            # Move source after rendering the confirmation, and verify a native
            # browser submission cannot move either ref using the pinned pair.
            git(source, "switch", "-c", branches["stale"], manual_tip.decode())
            old = commit(source, "stale-check.txt", PAYLOAD)
            _push(source, origin, cert, account, branches["stale"])
            stale = pull_url(contributor, expect, origin, branches["stale"], STALE_TITLE)
            stale_form = merge_form(contributor, old, manual_tip)
            moved = commit(source, "stale-check-more.txt", PAYLOAD)
            _push(source, origin, cert, account, branches["stale"])
            expected[branches["stale"]] = moved
            post(contributor, origin, "/pulls/merge", stale_form.locator('button[type="submit"]'), 409)
            assert _heads(source, origin, cert, reader) == expected
            assert contributor.goto(stale).status == 200
            expect(contributor.locator("#pull-comparison-state")).to_have_text("Сравнение устарело")
            assert not contributor.locator("#pull-merge").count()

            assert all(origins == (origin,) for path, origins in seen if not path.startswith("/git/"))
            _check_browser_errors(errors)
        finally:
            for context in contexts.values():
                context.close()
    print(f"PASS Chromium {name}: {'flat' if flat else 'nested'} branches, merge-tree equality and two ordered parents, "
          f"manual conflict, ACL/stale denial, Git fsck, local fonts and contrast "
          f"{theme['pageContrast']:.2f}/{theme['inputContrast']:.2f}/{theme['borderContrast']:.2f}:1")


def _tls(directory):
    cert, key = directory / "localhost.pem", directory / "localhost.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        "-out", str(cert), "-keyout", str(key),
    ], check=True, capture_output=True, timeout=15)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    pub = subprocess.run(["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"],
                         check=True, capture_output=True, timeout=15).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub,
                         check=True, capture_output=True, timeout=15).stdout
    return server, cert, base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", default=None, help="Use an existing Chromium binary")
    parser.add_argument("--screenshots", type=Path, help="Save synthetic screenshots outside the app folder")
    parser.add_argument("--flat-branches", action="store_true", help="Isolate merge behavior from hierarchical refs")
    args = parser.parse_args()
    shots = args.screenshots.resolve() if args.screenshots else None
    if shots:
        if shots.is_relative_to(Path(__file__).resolve().parent):
            parser.error("Screenshots must live outside the release folder")
        shots.mkdir(parents=True, exist_ok=True)
    try:
        from playwright.sync_api import expect, sync_playwright
    except ImportError as exc:
        raise SystemExit("Optional test requires Python Playwright, Chromium, and OpenSSL.") from exc

    with tempfile.TemporaryDirectory(prefix="rv-v011-browser-") as temp, sync_playwright() as pw:
        work = Path(temp)
        tls, cert, pin = _tls(work)
        # Allow the otherwise untrusted key of this loopback fixture only.
        # Stock Git is given the matching CA; no generic HTTPS verification bypass.
        browser = pw.chromium.launch(headless=True, executable_path=args.chromium,
                                     args=["--disable-dev-shm-usage", "--ignore-certificate-errors-spki-list=" + pin])
        try:
            for name, options in (
                ("desktop-dark", {"viewport": {"width": 1440, "height": 900}, "color_scheme": "dark"}),
                ("mobile-light", {"viewport": {"width": 390, "height": 664}, "color_scheme": "light",
                                  "device_scale_factor": 2, "is_mobile": True, "has_touch": True}),
            ):
                home = work / name
                home.mkdir(mode=0o700)
                _profile(browser, tls, cert, home, name, options, expect, shots, args.flat_branches)
        finally:
            browser.close()


if __name__ == "__main__":
    main()
