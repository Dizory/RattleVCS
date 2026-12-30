#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Second-factor enrollment, sign-in and recovery on disposable fixture data."""
import argparse
import base64
import hashlib
import hmac
import ipaddress
import re
import runpy
import sys
import time
from pathlib import Path

fixture = runpy.run_path(str(Path(__file__).with_name("verify-native-account.py")))
Browser, form, require = (fixture[k] for k in ("Browser", "form", "require"))
URL = "/account/two-factor"
USER = "authenticator-user"


def otp(seed, offset):
    instant = int(time.time()) // 30 + offset
    result = hmac.new(base64.b32decode(seed), instant.to_bytes(8, "big"), hashlib.sha1).digest()
    n = result[-1] & 15
    value = int.from_bytes(result[n:n+4], "big") & 0x7fff_ffff
    return f"{value % 1000000:06d}"


def codes(page):
    block = re.search(r'<ul class="backup-codes".*?</ul>', page, re.S)
    require(block, "one-time backup receipt")
    values = re.findall(r"<code>((?:[a-f0-9]{8}-){3}[a-f0-9]{8})</code>", block[0])
    require(len(values) == len(set(values)) == 8, "eight distinct one-time codes")
    return values


def challenge(client, password):
    page = client.page("/login", dict(username=USER, password=password))
    require('name="otp"' in page and 'name="password"' not in page and password not in page,
            "second factor without password reflection")
    require(not client.session and client.page("/account", status=303) == "/login", "not signed in between factors")
    return form(page, "/login", "challenge")


def second(client, proof, value, status=303):
    result = client.page("/login", dict(proof, otp=value), status)
    if status == 303:
        require(client.session and result == "/", "session begins after both factors")
    else:
        require(not client.session, "invalid response did not create a session")
    return result


def first(ip, password, state, qr, zbar):
    owner, stale = Browser(ip), Browser(ip)
    owner.login(USER, password)
    stale.login(USER, password)
    require(URL in owner.page("/account/security"), "reachable from security")
    begin = dict(form(owner.page(URL), URL, "csrf"), action="begin", password=password)
    owner.page(URL, dict(begin, csrf="no"), 403)
    owner.page(URL, dict(begin, password="invalid-password"), 403)
    owner.page(URL, begin, 403, site="cross-site")
    setup = owner.page(URL, begin)
    seed = re.search(r'class="enrollment-key"[^>]*>([A-Z2-7]{32})</code>', setup)
    require(seed and password not in setup and seed[1] not in owner.page(URL), "single-use provisioning page")
    seed = seed[1]
    if qr or zbar:
        require('class="enrollment-qr"' in setup and "otpauth://" not in setup, "local enrollment QR")
    if zbar:
        verify_qr(setup, seed)
    pending = dict(form(setup, URL, "csrf", "request"), action="confirm")
    stale.page(URL, dict(pending, otp=otp(seed, -1), **form(stale.page(URL), URL, "csrf")), 409)
    require(seed not in owner.page(URL, dict(pending, otp="invalid"), 403), "retry does not display the secret")
    activation = otp(seed, -1)
    result = owner.page(URL, dict(pending, otp=activation))
    values = codes(result)
    require(seed not in result, "accepted setup never repeats seed")
    require(stale.page("/account", status=303) == "/login", "enabling invalidates other sessions")
    owner.page(URL, dict(pending, otp=activation), 409)
    fresh = Browser(ip)
    proof = challenge(fresh, password)
    second(fresh, proof, activation, 401)
    live = otp(seed, 0)
    second(fresh, proof, live)
    consumed = Browser(ip)
    second(consumed, proof, values[0], 401)
    proof = challenge(consumed, password)
    second(consumed, proof, live, 401)
    second(consumed, proof, values[0])
    current = owner.page(URL)
    require("Protection is on" in current and "<strong>7</strong>" in current, "count reflects redemption")
    require(all(v not in current for v in values), "backup codes never reappear")
    # Private tmpfs synthetic fixture state only. It is not a service file.
    with state.open("x", encoding="ascii") as out:
        out.write("\n".join(values))
    print("Verified TOTP, enrollment, session invalidation, ephemeral challenge and single-use backup codes.")


def reopened(ip, password, state):
    saved = state.read_text("ascii").splitlines()
    client = Browser(ip)
    proof = challenge(client, password)
    second(client, proof, saved[0], 401)
    second(client, proof, saved[1])
    security = client.page(URL)
    require("<strong>6</strong>" in security, "unused recovery state after replacement")
    waiting = Browser(ip)
    proof = challenge(waiting, password)
    base = dict(form(security, URL, "csrf"), action="rotate", password=password, otp=saved[2])
    client.page(URL, dict(base, password="incorrect value"), 403)
    new = codes(client.page(URL, base))
    require(not (set(new) & set(saved)), "rotation replaced the entire set")
    second(waiting, proof, new[0], 401)
    proof = challenge(waiting, password)
    second(waiting, proof, saved[3], 401)
    second(waiting, proof, new[0])
    reset = dict(form(client.page(URL), URL, "csrf"), action="disable", password=password)
    client.page(URL, dict(reset, otp=new[0]), 403)
    require(client.page(URL, dict(reset, otp=new[1]), 303) == URL, "disable with password and unused proof")
    require(waiting.page("/account", status=303) == "/login", "disable invalidates other sessions")
    Browser(ip).login(USER, password)
    state.unlink()
    print("Verified persisted enforcement, spent codes, key rotation, protected disable and password sign-in.")


def verify_qr(page, seed):
    """Independently decode SVG pixels on Linux fixtures with libzbar."""
    import ctypes as c
    zbar = c.CDLL("libzbar.so.0")
    pointer = c.c_void_p

    def api(name, result, *args):
        fn = getattr(zbar, "zbar_" + name)
        fn.restype = result
        fn.argtypes = args
        return fn
    mark = re.search(r'<svg class="enrollment-qr".*?viewBox="0 0 (\d+) \d+".*?<path fill="black" d="([^"]+)"', page, re.S)
    require(mark, "bounded QR matrix")
    size = int(mark[1])
    require(29 <= size <= 105, "QR dimensions")
    pixels = bytearray([255] * (size * size))
    for x, y, width in re.findall(r"M(\d+) (\d+)h(\d+)v1h-\d+z", mark[2]):
        offset = int(y) * size + int(x)
        pixels[offset:offset+int(width)] = bytes(int(width))
    samples = b"".join(b"".join(bytes([pixel]) * 6 for pixel in pixels[j:j+size]) * 6
                       for j in range(0, len(pixels), size))
    scanner = api("image_scanner_create", pointer)()
    image = api("image_create", pointer)()
    require(scanner and image, "zbar fixture")
    try:
        api("image_set_format", None, pointer, c.c_ulong)(image, int.from_bytes(b"Y800", "little"))
        api("image_set_size", None, pointer, c.c_uint, c.c_uint)(image, size*6, size*6)
        api("image_set_data", None, pointer, c.c_char_p, c.c_ulong, pointer)(image, samples, len(samples), None)
        require(api("scan_image", c.c_int, pointer, pointer)(scanner, image) == 1, "readable QR")
        symbol = api("image_first_symbol", pointer, pointer)(image)
        issuer = "RattleVCS%20" + fixture["HOST"]
        expected = f"otpauth://totp/{issuer}:{USER}?secret={seed}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"
        require(symbol and api("symbol_get_data", c.c_char_p, pointer)(symbol) == expected.encode(),
                "QR matches the displayed enrollment key and the right instance")
    finally:
        api("image_destroy", None, pointer)(image)
        api("image_scanner_destroy", None, pointer)(scanner)
    print("Independently decoded the local enrollment QR matrix.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address")
    parser.add_argument("state", type=Path)
    parser.add_argument("--reopen", action="store_true")
    parser.add_argument("--qr", action="store_true", help="require the image's QR capability")
    parser.add_argument("--zbar", action="store_true", help="verify the payload using local libzbar")
    args = parser.parse_args()
    require(ipaddress.ip_address(args.address).is_private, "isolated edge address only")
    bootstrap = sys.stdin.readline().rstrip("\n")
    require(re.fullmatch(r"[a-f0-9]{64}", bootstrap), "synthetic input")
    password = hashlib.sha256(("factor:" + bootstrap).encode()).hexdigest()
    if args.reopen:
        reopened(args.address, password, args.state)
    else:
        admin = Browser(args.address)
        admin.login("owner", bootstrap)
        fixture["new_user"](admin, USER, "reader", password)
        first(args.address, password, args.state, args.qr, args.zbar)


if __name__ == "__main__":
    main()
