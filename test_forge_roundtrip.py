"""Black-box forge smoke test: disposable loopback HTTP, no live target or tokens.

The local backend normally sits behind HTTPS. Send the configured origin as a
header and forward the Secure cookie explicitly here; this is not browser TLS
coverage. Stock Git is a test client only, not the server's runtime backend.
"""

import base64
import contextlib
import http.client
from html.parser import HTMLParser
from http.cookies import SimpleCookie
import io
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading
from urllib.parse import urlencode

from forge_auth import Store
from forge_server import make_server


ORIGIN = "https://forge.example.invalid"
COOKIE = "__Host-rvsession"
SAMPLE = "first-project"
SECOND = "second-project"
PREVIEW = "Проверка Git <пример> & исходник\n".encode()


def require(condition, label):
    if not condition:
        raise AssertionError(label)


class FormFields(HTMLParser):
    def __init__(self, content):
        super().__init__()
        self.inputs = []
        self.feed(content.decode("utf-8"))

    def handle_starttag(self, tag, attrs):
        if tag == "input":
            self.inputs.append(dict(attrs))

    def values(self, name):
        return [item.get("value", "") for item in self.inputs if item.get("name") == name]


class Response:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body

    def csrf(self):
        tokens = FormFields(self.body).values("csrf")
        require(bool(tokens and all(tokens)), "Authenticated page omits CSRF fields")
        require(len(set(tokens)) == 1, "Authenticated page uses inconsistent CSRF tokens")
        return tokens[0]

    def session_cookie(self):
        cookies = SimpleCookie()
        for header in self.headers.get_all("Set-Cookie", []):
            cookies.load(header)
        require(COOKIE in cookies, "Successful login did not set the session cookie")
        cookie = cookies[COOKIE]
        require(cookie["secure"] and cookie["httponly"] and cookie["path"] == "/"
                and not cookie["domain"] and cookie["samesite"].lower() in ("strict", "lax"),
                "Cookie lacks Secure, HttpOnly, SameSite or __Host- attributes")
        return cookie.OutputString().split(";", 1)[0]


class Client:
    def __init__(self, port):
        self.port = port

    def get(self, route, **kwargs):
        return self.call("GET", route, **kwargs)

    def post(self, route, form, **kwargs):
        kwargs.setdefault("origin", ORIGIN)
        return self.call("POST", route, form=form, **kwargs)

    def call(self, method, route, *, form=None, origin=None, cookie=None, headers=None):
        headers = dict(headers or {})
        if form is not None:
            body = urlencode(form).encode("ascii")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = None
        if origin is not None:
            headers["Origin"] = origin
        if cookie is not None:
            headers["Cookie"] = cookie
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            connection.request(method, route, body=body, headers=headers)
            with connection.getresponse() as result:
                return Response(result.status, result.headers, result.read())
        finally:
            connection.close()

    def git_url(self, slug):
        return f"http://127.0.0.1:{self.port}/git/{slug}.git"


@contextlib.contextmanager
def running(root):
    server = make_server(root, ("127.0.0.1", 0), ORIGIN)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield Client(server.server_address[1])
    finally:
        server.shutdown()
        thread.join(timeout=10)
        server.server_close()
        require(not thread.is_alive(), "Loopback server failed to shut down")


def redirected(result):
    return result.status in (302, 303)


def denied(result):
    return 400 <= result.status < 500 or (
        redirected(result) and result.headers.get("Location") in ("/", "/login"))


def log_in(client, name, password):
    result = client.post("/login", {"username": name, "password": password})
    require(redirected(result), f"Login did not redirect for {name}: {result.status}")
    return result.session_cookie()


def basic(name, password):
    encoded = base64.b64encode(f"{name}:{password}".encode("ascii")).decode("ascii")
    return f"Basic {encoded}"


def git(cwd, *args, account=None, expect_failure=False):
    # No external credential helper, global Git config, prompts, or proxy.
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GIT_", "CURL_")) and not key.upper().endswith("_PROXY")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/bin/false")
    if account:
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader",
                   GIT_CONFIG_VALUE_0="Authorization: " + basic(*account))
    result = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, timeout=60)
    if expect_failure:
        require(result.returncode != 0, f"Forbidden git {args[0]} succeeded")
        return result.stderr.lower()
    # All local paths and credentials are fixtures; keep captured Git output out of logs.
    require(result.returncode == 0, f"Stock git {args[0]} failed (exit {result.returncode})")
    return result.stdout.strip()


def commit(source, name, payload):
    (source / name).write_bytes(payload)
    git(source, "add", name)
    git(source, "-c", "user.name=Forge Test", "-c", "user.email=forge@example.invalid",
        "commit", "-qm", f"Fixture {name}")
    return git(source, "rev-parse", "HEAD")


def password():
    return secrets.token_urlsafe(27)


def _exercise():
    admin = ("owner", password())
    reader = ("reader", password())
    writer = ("writer", password())
    bad = password()
    read_advert = f"/git/{SAMPLE}.git/info/refs?service=git-upload-pack"
    write_advert = f"/git/{SAMPLE}.git/info/refs?service=git-receive-pack"

    with tempfile.TemporaryDirectory(prefix="rv-test-forge-") as temporary:
        work = Path(temporary)
        root = work / "forge"
        root.mkdir(mode=0o700)
        Store(root / "auth").bootstrap(*admin)
        src = work / "source"
        src.mkdir()
        git(src, "init", "--object-format=sha1", "-b", "main", "-q")
        first = commit(src, "first.txt", PREVIEW)

        with running(root) as http:
            response = http.get("/")
            require(response.status == 200 and FormFields(response.body).values("password"),
                    "First visit did not render a login form")
            require(COOKIE not in str(response.headers), "Anonymous first visit issued a session")
            require(response.headers.get("Cache-Control") == "no-store" and
                    "frame-ancestors 'none'" in response.headers.get("Content-Security-Policy", ""),
                    "Login page missing anti-caching/clickjacking headers")
            style = http.get("/assets/forge.css")
            require(style.status == 200 and style.headers.get("Content-Type", "").startswith("text/css")
                    and len(style.body) > 100, "Forge stylesheet unavailable")
            require(denied(http.post("/login", dict(zip(("username", "password"), admin)), origin=None)),
                    "Login accepted a missing Origin")
            require(denied(http.post("/login", dict(zip(("username", "password"), admin)), origin=ORIGIN + ".invalid")),
                    "Login accepted a different Origin")
            response = http.post("/login", {"username": admin[0], "password": bad})
            require(response.status == 401 and COOKIE not in str(response.headers), "Wrong password issued a live session")
            owner_cookie = log_in(http, *admin)
            home = http.get("/", cookie=owner_cookie)
            require(home.status == 200, "Authenticated repository list unavailable")
            repo_csrf = home.csrf()
            require(denied(http.post("/repos", {"slug": SAMPLE}, cookie=owner_cookie)),
                    "Missing CSRF token allowed repository creation")
            require(denied(http.post("/repos", {"slug": SAMPLE, "csrf": "not-the-session-token"}, cookie=owner_cookie)),
                    "Incorrect CSRF token allowed repository creation")
            require(denied(http.post("/repos", {"slug": SAMPLE, "csrf": repo_csrf}, origin=ORIGIN + ".invalid", cookie=owner_cookie)),
                    "Correct CSRF token allowed wrong-origin repository creation")
            for slug in (SAMPLE, SECOND):
                response = http.post("/repos", {"slug": slug, "csrf": repo_csrf}, cookie=owner_cookie)
                require(redirected(response), f"Creating {slug} did not redirect: {response.status}")
                empty = http.get(f"/r/{slug}", cookie=owner_cookie)
                require(empty.status == 200 and "Веток пока нет".encode() in empty.body,
                        "Unborn default branch not rendered as an empty repository")
            duplicate = http.post("/repos", {"slug": SAMPLE, "csrf": repo_csrf}, cookie=owner_cookie)
            require(duplicate.status == 409, "Duplicate repository name was not rejected")
            home = http.get("/", cookie=owner_cookie)
            require(all(slug.encode() in home.body for slug in (SAMPLE, SECOND)), "Repository list omitted a created repo")

            settings = http.get("/settings", cookie=owner_cookie)
            require(settings.status == 200, "Owner settings unavailable")
            settings_csrf = settings.csrf()
            for (name, secret), role in ((reader, "reader"), (writer, "writer")):
                response = http.post("/users", {"username": name, "password": secret, "role": role,
                                                "csrf": settings_csrf}, cookie=owner_cookie)
                require(redirected(response), f"Creating a {role} account did not redirect: {response.status}")
            for account in (reader, writer):
                # Grant only SAMPLE. The global reader ceiling keeps either
                # contributor grant read-only until the account becomes writer.
                response = http.post("/access", {
                    "csrf": settings_csrf, "slug": SAMPLE,
                    "username": account[0], "level": "contributor",
                }, cookie=owner_cookie)
                require(redirected(response), "Owner could not grant access to the first repository")
            reader_cookie = log_in(http, *reader)
            writer_cookie = log_in(http, *writer)
            for cookie in (reader_cookie, writer_cookie):
                require(denied(http.get("/settings", cookie=cookie)), "Non-admin reached settings")
                resp = http.get("/r/" + SAMPLE, cookie=cookie)
                require(resp.status == 200, "Non-admin cannot view the repository")
                # Sending the user's own valid CSRF token is necessary but does not confer an owner role.
                csrf = resp.csrf()
                resp = http.post("/users", {"username": "untitled", "password": bad, "role": "reader",
                                            "csrf": csrf}, cookie=cookie)
                require(resp.status == 403, "Non-owner created a user")
                resp = http.post("/repos", {"slug": "untitled", "csrf": csrf}, cookie=cookie)
                require(resp.status == 403, "Non-owner created a repository")

            for header in (None, {"Authorization": basic(reader[0], bad)}):
                response = http.get(read_advert, headers=header)
                require(response.status == 401 and response.headers.get("WWW-Authenticate", "").startswith("Basic"),
                        "Unauthenticated Git did not get a Basic challenge")
            require(http.get(read_advert, cookie=reader_cookie).status == 401,
                    "Browser session unexpectedly acts as a Git credential")
            require(http.get(write_advert, headers={"Authorization": basic(*reader)}).status in (401, 403),
                    "Reader received receive-pack advertisement")
            require(http.get(write_advert, headers={"Authorization": basic(*writer)}).status == 200,
                    "Writer did not get receive-pack advertisement")

            url = http.git_url(SAMPLE)
            git(src, "push", url, "main", account=reader, expect_failure=True)
            git(src, "push", url, "main", account=writer)
            require(git(src, "ls-remote", url, "refs/heads/main", account=reader).split() ==
                    [first, b"refs/heads/main"], "Pushed main is missing or points to a different commit")
            git(src, "push", url, "HEAD:refs/heads/topic", account=writer)
            require(git(src, "ls-remote", url, "refs/heads/topic", account=reader).split()==[first,b"refs/heads/topic"],
                    "Named branch did not publish the expected tip")
            git(src, "ls-remote", http.git_url(SECOND), account=reader, expect_failure=True)
            git(work, "clone", url, "clone", account=reader)
            require(git(work / "clone", "rev-parse", "HEAD") == first, "Reader clone has wrong commit")
            require((work / "clone" / "first.txt").read_bytes() == PREVIEW, "Reader clone changed bytes")
            git(work / "clone", "fsck", "--strict")
            browser = http.get(f"/r/{SAMPLE}", cookie=reader_cookie)
            require(browser.status == 200 and b"first.txt" in browser.body and b"Fixture first.txt" in browser.body,
                    "Repository page omitted a pushed tree entry or commit")
            browser = http.get(f"/r/{SAMPLE}?branch=main&path=first.txt", cookie=reader_cookie)
            require(browser.status == 200 and b"&lt;" in browser.body and b"&gt; &amp;" in browser.body,
                    "Source preview omitted or failed to escape text")
            require(http.get(f"/r/{SAMPLE}?branch=main&path=missing.txt", cookie=reader_cookie).status == 404,
                    "Missing source file did not return 404")
            require(http.post("/logout", {"csrf": settings_csrf}, cookie=reader_cookie).status == 403,
                    "A different session's CSRF token allowed logout")
            reader_csrf = browser.csrf()
            result = http.post("/logout", {"csrf": reader_csrf}, cookie=reader_cookie)
            require(redirected(result) and "Max-Age=0" in result.headers.get("Set-Cookie", ""),
                    "Logout did not expire the session cookie")
            require(http.get(f"/r/{SAMPLE}", cookie=reader_cookie).status == 403,
                    "A logged-out cookie still granted repository access")

            response = http.post("/roles", {"username": writer[0], "role": "reader", "csrf": settings_csrf},
                                 cookie=owner_cookie)
            require(redirected(response), "Owner cannot change a writer's role")
            require(http.get(write_advert, headers={"Authorization": basic(*writer)}).status in (401, 403),
                    "Demoted writer can still advertise receive-pack")
            require(http.get(f"/r/{SAMPLE}", cookie=writer_cookie).status == 403,
                    "Role change did not invalidate an old browser session")
            tip = commit(src, "second.txt", b"persistence\n")
            git(src, "push", url, "main", account=writer, expect_failure=True)
            response = http.post("/roles", {"username": reader[0], "role": "writer", "csrf": settings_csrf},
                                 cookie=owner_cookie)
            require(redirected(response), "Owner cannot promote a reader")
            git(src, "push", url, "main", account=reader)

        with running(root) as http:
            new_owner = log_in(http, *admin)
            home = http.get("/", cookie=new_owner)
            require(home.status == 200 and all(slug.encode() in home.body for slug in (SAMPLE, SECOND)),
                    "Repositories not preserved across fresh server instance")
            url = http.git_url(SAMPLE)
            git(work, "clone", url, "restarted", account=writer)
            final = work / "restarted"
            require(git(final, "rev-parse", "HEAD") == tip, "Second commit lost across restart")
            require((final / "second.txt").read_bytes() == b"persistence\n", "Persisted commit changed bytes")
            git(final, "fsck", "--strict")
            require(http.get(write_advert, headers={"Authorization": basic(*writer)}).status in (401, 403),
                    "Demoted role not preserved across restart")
            require(http.get(write_advert, headers={"Authorization": basic(*reader)}).status == 200,
                    "Promoted role not preserved across restart")

    accounts = (admin, reader, writer, (reader[0], bad))
    cookies = (owner_cookie, reader_cookie, writer_cookie, new_owner)
    return (tuple(secret for _, secret in accounts) + tuple(basic(*account).split()[1] for account in accounts)
            + tuple(cookie.partition("=")[2] for cookie in cookies) + (settings_csrf, reader_csrf))


def test_forge_roundtrip():
    log = io.StringIO()
    with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
        sensitive = _exercise()
    require(not any(secret in log.getvalue() for secret in sensitive),
            "Forge application log contained a password, Basic credential, session cookie, or CSRF token")
    print("PASS: loopback forge first login, origin/CSRF gates, repository isolation, user roles, stock Git push/clone/fsck, restart and log hygiene")


if __name__ == "__main__":
    test_forge_roundtrip()
