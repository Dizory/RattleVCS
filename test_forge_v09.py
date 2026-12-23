"""Loopback-only v0.9 ACL/PAT acceptance with stock Git and real Rattle guest."""
import contextlib
from html.parser import HTMLParser
import io
from pathlib import Path
import re
import tempfile
import time
from unittest.mock import patch
from urllib.parse import urlencode

from forge_auth import Store
import forge_auth
from test_forge_roundtrip import FormFields, basic, commit, git, log_in, password, require, running

ALPHA = "alpha-private"
BETA = "beta-private"
PAYLOAD = b"Rattle guest accepts this exact fixture.\n"
_PAT = re.compile(rb"rvp_[A-Za-z0-9_-]{43}")


class Markup(HTMLParser):
    def __init__(self, value):
        super().__init__()
        self.links = []
        self.attributes = []
        self.feed(value.decode("utf-8"))

    def handle_starttag(self, tag, attrs):
        self.attributes.extend(value for name, value in attrs if value is not None)
        self.links.extend(value for name, value in attrs if name in ("href", "action", "src") and value is not None)


def _repo_routes(response):
    return {link for link in Markup(response.body).links if link.startswith("/r/")}


def _advert(http, slug, account, *, write=False):
    service = "git-receive-pack" if write else "git-upload-pack"
    return http.get(f"/git/{slug}.git/info/refs?service={service}", headers={"Authorization": basic(*account)})


def _assert_hidden(http, slug, account, cookie):
    detail = http.get(f"/r/{slug}", cookie=cookie)
    require(detail.status == 404, "Repository with no ACL did not return the same not-found status as an absent repository")
    require(slug.encode() not in detail.body, "Forbidden repository detail echoed the repository name")
    for write in (False, True):
        reply = _advert(http, slug, account, write=write)
        require(reply.status == 404 and b"application/x-git-" not in str(reply.headers).encode(),
                "Smart HTTP exposed an advertisement without a repo grant")


def _issue(http, cookie, slug, scope, label):
    tokens = http.get("/tokens", cookie=cookie)
    require(tokens.status == 200 and not _PAT.search(tokens.body), "Token index exposed a secret or was unavailable")
    before = set(FormFields(tokens.body).values("id"))
    csrf = tokens.csrf()
    response = http.post("/tokens/issue", {
        "csrf": csrf, "slug": slug, "days": "1", "scope": scope, "label": label,
    }, cookie=cookie)
    require(response.status == 200 and response.headers.get("Cache-Control") == "no-store",
            "Successful token reveal did not return an uncacheable response")
    matches = _PAT.findall(response.body)
    require(len(matches) == 1, "Token creation should reveal the generated secret exactly once")
    token = matches[0].decode("ascii")
    require(token not in str(response.headers), "A PAT escaped into HTTP headers")
    require(all(token not in attr for attr in Markup(response.body).attributes),
            "A PAT appeared in a link, form or attribute instead of visible one-time text")
    listing = http.get("/tokens", cookie=cookie)
    require(token.encode() not in listing.body and token not in str(listing.headers),
            "Token secret reappeared in ordinary token index or headers")
    ids = set(FormFields(listing.body).values("id")) - before
    require(len(ids) == 1, "New token metadata did not contain exactly one new revocation identifier")
    return token, ids.pop(), csrf


def _exercise():
    owner, writer, reader = (("owner", password()), ("writer", password()), ("reader", password()))
    with tempfile.TemporaryDirectory(prefix="rv-test-v09-") as directory:
        work = Path(directory)
        root = work / "forge"
        root.mkdir(mode=0o700)
        store = Store(root / "auth")
        store.bootstrap(*owner)
        source = work / "source"
        source.mkdir(mode=0o700)
        git(source, "init", "--object-format=sha1", "-b", "main", "-q")
        initial = commit(source, "fixture.txt", PAYLOAD)

        with running(root) as http:
            owner_cookie = log_in(http, *owner)
            owner_csrf = http.get("/settings", cookie=owner_cookie).csrf()
            for slug in (ALPHA, BETA):
                require(http.post("/repos", {"slug": slug, "csrf": owner_csrf}, cookie=owner_cookie).status == 303,
                        "Owner could not create both repositories via HTTP")
            for name, secret in (writer, reader):
                require(http.post("/users", {"username": name, "password": secret, "role": name, "csrf": owner_csrf},
                                  cookie=owner_cookie).status == 303, "Owner could not create a test account")
            writer_cookie = log_in(http, *writer)
            reader_cookie = log_in(http, *reader)
            require(_repo_routes(http.get("/", cookie=owner_cookie)) == {f"/r/{ALPHA}", f"/r/{BETA}"},
                    "Owner's repository list did not show both repositories")
            for account, cookie in ((writer, writer_cookie), (reader, reader_cookie)):
                require(not _repo_routes(http.get("/", cookie=cookie)), "New non-owner saw an ungranted repo")
                for slug in (ALPHA, BETA):
                    _assert_hidden(http, slug, account, cookie)
                require(http.get("/r/absent", cookie=cookie).status == 404, "Nonexistent repo not found response changed")

            writer_csrf = http.get("/", cookie=writer_cookie).csrf()
            require(http.post("/access", {"csrf": writer_csrf, "slug": BETA, "username": writer[0],
                                          "level": "contributor"}, cookie=writer_cookie).status == 403,
                    "Non-owner changed its own ACL")
            for account in (writer, reader):
                require(http.post("/access", {"csrf": owner_csrf, "slug": ALPHA, "username": account[0],
                                              "level": "contributor"}, cookie=owner_cookie).status == 303,
                        "Owner could not grant the one intended repository")
            for account, cookie in ((writer, writer_cookie), (reader, reader_cookie)):
                require(_repo_routes(http.get("/", cookie=cookie)) == {f"/r/{ALPHA}"},
                        "ACL-isolated list did not contain exactly the granted repository")
                require(http.get(f"/r/{ALPHA}", cookie=cookie).status == 200, "Granted repository detail unavailable")
                _assert_hidden(http, BETA, account, cookie)

            require(_advert(http, ALPHA, reader).status == 200, "Global reader lost read access")
            require(_advert(http, ALPHA, reader, write=True).status == 403,
                    "Contributor grant bypassed the global reader ceiling")
            require(http.get(f"/git/{ALPHA}.git/info/refs?service=git-upload-pack",
                             cookie=writer_cookie).status == 401, "Session cookie acted as Git credential")
            require(http.post("/tokens/issue", {"csrf": writer_csrf, "slug": BETA,
                                              "days": "1", "scope": "read", "label": "Not granted"},
                              cookie=writer_cookie).status == 400, "Issued a token for an inaccessible repository")
            reader_csrf = http.get("/tokens", cookie=reader_cookie).csrf()
            require(http.post("/tokens/issue", {"csrf": reader_csrf, "slug": ALPHA,
                                              "days": "1", "scope": "write", "label": "Not allowed"},
                              cookie=reader_cookie).status == 400, "Issued a write token for a global reader")

            read_token, read_id, reader_csrf = _issue(http, reader_cookie, ALPHA, "read", "Read fixture")
            write_token, write_id, writer_csrf = _issue(http, writer_cookie, ALPHA, "write", "Write fixture")
            reader_pat, writer_pat = (reader[0], read_token), (writer[0], write_token)
            url = http.git_url(ALPHA)
            require(_advert(http, ALPHA, reader_pat, write=True).status == 403, "Read PAT received push advertisement")
            require(_advert(http, BETA, writer_pat).status == 401, "A PAT was recognized outside its bound repo")
            require(_advert(http, ALPHA, (owner[0], write_token)).status == 401,
                    "PAT was recognized with the wrong account")
            require(http.post("/login", {"username": writer[0], "password": write_token}).status == 401,
                    "A Git PAT could open a browser session")

            denied_push = git(source, "push", url, "main", account=reader_pat, expect_failure=True)
            require(read_token.encode() not in denied_push, "Stock Git error exposed its read PAT")
            git(source, "push", url, "main", account=writer_pat)
            git(work, "clone", url, "from-pat", account=reader_pat)
            clone = work / "from-pat"
            require(git(clone, "rev-parse", "HEAD") == initial and (clone / "fixture.txt").read_bytes() == PAYLOAD,
                    "Stock Git push/clone did not round-trip exact fixture")
            git(clone, "fsck", "--strict")
            git(work, "clone", http.git_url(BETA), "forbidden", account=writer, expect_failure=True)
            source_page = http.get(f"/r/{ALPHA}?branch=main&path=fixture.txt", cookie=reader_cookie)
            require(source_page.status == 200 and PAYLOAD.rstrip() in source_page.body, "Granted file preview missing")
            malformed_path = urlencode({"branch": "main", "path": "../fixture.txt"})
            require(http.get(f"/r/{ALPHA}?{malformed_path}", cookie=reader_cookie).status in (400, 404),
                    "Malformed repository-relative filename was accepted")

            require(http.post("/tokens/revoke", {"csrf": writer_csrf, "id": read_id},
                              cookie=writer_cookie).status == 303, "Well-formed foreign-token request did not return safely")
            require(_advert(http, ALPHA, reader_pat).status == 200, "A different account could revoke a reader's PAT")
            expiry = next(item["expires_at"] for item in store.list_pats(writer[0]) if item["id"] == write_id)
            with patch.object(forge_auth.time, "time", return_value=expiry):
                require(_advert(http, ALPHA, writer_pat, write=True).status == 401, "PAT stayed active at expiry boundary")
            require(time.time() < expiry, "Expiry fixture expected a future timestamp")

            require(http.post("/tokens/revoke", {"csrf": reader_csrf, "id": read_id},
                              cookie=reader_cookie).status == 303, "Reader could not revoke its PAT")
            require(_advert(http, ALPHA, reader_pat).status == 401, "Revoked PAT could still advertise refs")
            require(http.post("/roles", {"csrf": owner_csrf, "username": writer[0], "role": "reader"},
                              cookie=owner_cookie).status == 303, "Owner could not demote writer")
            require(_advert(http, ALPHA, writer_pat, write=True).status == 401, "Demotion did not revoke write PAT")
            require(_advert(http, ALPHA, writer, write=True).status == 403, "Demoted password could still write")
            require(_advert(http, ALPHA, writer).status == 200, "Demotion removed intended read access")
            require(http.get(f"/r/{ALPHA}", cookie=writer_cookie).status == 403, "Demoted browser session survived")

            old_response = http.get("/tokens", cookie=reader_cookie)
            require(read_token.encode() not in old_response.body and write_token.encode() not in old_response.body,
                    "Old PAT leaked into the normal UI after removal")
            require(http.post("/access", {"csrf": owner_csrf, "slug": ALPHA, "username": reader[0], "level": "none"},
                              cookie=owner_cookie).status == 303, "Owner could not remove repository grant")
            _assert_hidden(http, ALPHA, reader, reader_cookie)

    all_secrets = [owner[1], writer[1], reader[1], read_token, write_token]
    all_secrets += [basic(*account).split()[1] for account in (owner, writer, reader, reader_pat, writer_pat)]
    all_secrets += [value.partition("=")[2] for value in (owner_cookie, reader_cookie, writer_cookie)]
    all_secrets += [owner_csrf, reader_csrf, writer_csrf]
    return all_secrets


def test_forge_v09():
    log = io.StringIO()
    with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
        secrets = _exercise()
    require(not any(secret in log.getvalue() for secret in secrets), "Forge emitted secrets in backend diagnostics")
    print("PASS v0.9: repo ACL isolation, account roles, PAT scope/expiry/revocation, stock Git push/clone/fsck and no secret logs")


if __name__ == "__main__":
    test_forge_v09()
