#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Single-use login test, only inside the synthetic Docker fixture's network."""
import http.client
from http.cookies import SimpleCookie
import ipaddress
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
from urllib.parse import urlencode

HOST = "forge.example.org"
ORIGIN = "https://" + HOST
LOGIN, RESET = "/login", "/login?reset"


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def issue(root, revision, *, refused=False):
    # Expose only synthetic mount aliases to the operator, without changing
    # access to the private parent or the other Docker fixtures.
    script = Path(__file__).with_name("issue-native-login.py").read_bytes()
    job = subprocess.run([
        "unshare", "--mount", "--propagation", "private", "bash", "-euc", """
        mount -t tmpfs -o mode=755 tmpfs /run
        for part in active journal; do
            mkdir -m755 "/run/$part"
            mount --bind "$1/$part" "/run/$part"
        done
        exec setpriv --reuid=65532 --regid=65532 --clear-groups --no-new-privs \
            python3 -IB - /run owner --expect-revision "$2"
        """, "operator", str(root), str(revision)
    ], input=script, capture_output=True, timeout=15)
    if refused:
        require(job.returncode and not job.stdout, "stale operator command must not issue a code")
        return
    require(job.returncode == 0 and re.fullmatch(rb"rv1_[0-9]{10}_[a-zA-Z0-9_-]{24}\n", job.stdout),
            "synthetic issuer")
    code = job.stdout.decode("ascii").strip()
    require(86000 <= int(code[4:14]) - time.time() <= 86400, "code expiry")
    return code


def request(ip, path, status, form=None, cookie="", *, site="same-origin", origin=ORIGIN):
    headers = {"Host": HOST, "X-Forwarded-Proto": "https", "Sec-Fetch-Mode": "navigate",
               "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": site,
               "Cookie": "__Host-rvlocale=en" + ("; " + cookie if cookie else "")}
    body = None
    if form is not None:
        headers.update({"Origin": origin, "Content-Type": "application/x-www-form-urlencoded"})
        body = urlencode(form).encode("ascii")
    conn = http.client.HTTPConnection(ip, 18081, timeout=15)
    try:
        conn.request("GET" if body is None else "POST", path, body=body, headers=headers)
        response = conn.getresponse()
        text = response.read(32768).decode("utf-8")
        require(response.status == status, f"{path} expected {status}, got {response.status}")
        require(response.getheader("Cache-Control") == "no-store", "private response")
        for key in ("password", "repeat_password"):
            if form and form.get(key):
                require(form[key] not in text, "credential not reflected")
        cookies = [v for k, v in response.getheaders() if k.lower() == "set-cookie"]
        require(len(cookies) <= 1 and (not cookies or status == 303), "cookie only on redirect")
        return text, response.getheader("Location"), cookies[0] if cookies else ""
    finally:
        conn.close()


def run(ip, root, old):
    require(ipaddress.ip_address(ip).is_private and re.fullmatch(r"[a-f0-9]{64}", old), "synthetic inputs")
    require(root.is_absolute() and (root / "active/repos/sandbox.git").is_dir(), "synthetic repository")

    def login(value, status):
        return request(ip, LOGIN, status, {"username": "owner", "password": value})

    _, home, installed = login(old, 303)
    require(home == "/" and installed.startswith("__Host-rvsession="), "initial sign-in")
    code = issue(root, 0)
    issue(root, 0, refused=True)
    login(old, 401)
    revoked = installed.split(";")[0]
    require(request(ip, "/", 303, cookie=revoked)[1] == LOGIN, "revoked session goes to login")
    request(ip, "/settings", 403, cookie=revoked)
    require(request(ip, RESET, 303)[1] == LOGIN, "form needs a setup cookie")
    login(code[:4] + str(int(code[4:14]) - 60) + code[14:], 401)

    _, location, header = login(code, 303)
    require(location == RESET, "code leads to password setup")
    parsed = SimpleCookie(header)
    require(list(parsed) == ["__Host-rvreset"], "no regular session before password change")
    item = parsed["__Host-rvreset"]
    require(item["secure"] and item["httponly"] and item["samesite"].lower() == "strict"
            and not item["domain"] and item["path"] == "/" and item["max-age"] == "900", "setup cookie scope")
    cookie = header.split(";")[0]
    login(code, 401)
    require(request(ip, "/", 303, cookie=cookie)[1] == LOGIN, "setup credential cannot read repositories")
    page = request(ip, RESET, 200, cookie=cookie)[0]
    require(code not in page and item.value not in page and page.count('autocomplete="new-password"') == 2,
            "setup form contains no credential")
    proof = re.search(r'name="csrf" value="([a-f0-9]{64})"', page)
    require(proof, "setup form binding")
    new = secrets.token_urlsafe(27)
    form = dict(username="owner", password=new, repeat_password=new, csrf=proof[1])
    request(ip, RESET, 403, form, cookie, site="cross-site")
    request(ip, RESET, 400, form, cookie, origin="https://elsewhere.invalid")
    request(ip, RESET, 403, dict(form, csrf="0" * 64), cookie)
    request(ip, RESET, 403, dict(form, username="someone"), cookie)
    request(ip, RESET, 401, form, cookie + "; " + cookie)
    mismatch = request(ip, RESET, 200, dict(form, repeat_password=new + "x"), cookie)[0]
    require("don’t match" in mismatch, "password confirmation")
    for invalid in ("too-short", code, "rvp_" + secrets.token_urlsafe(32)):
        policy = request(ip, RESET, 200, dict(form, password=invalid, repeat_password=invalid), cookie)[0]
        require("512" in policy, "password policy")
    _, location, expired = request(ip, RESET, 303, form, cookie)
    require(location == LOGIN and expired.startswith("__Host-rvreset=;") and "Max-Age=0" in expired,
            "clear setup credential and require normal sign-in")
    request(ip, RESET, 401, form, cookie)
    login(code, 401)
    _, home, installed = login(new, 303)
    require(home == "/" and installed.startswith("__Host-rvsession="), "new password works")
    print("Verified operator reset, isolated password setup, replay refusal and fresh sign-in.", flush=True)


if __name__ == "__main__":
    run(sys.argv[1], Path(sys.argv[2]), sys.stdin.readline().strip())
