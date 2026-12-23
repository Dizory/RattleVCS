#!/usr/bin/env python3
"""Offline rebuild of the narrow Primer assets used in the Forge UI."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

NODE_LOCK = "43528d1b464a1ee1d3d7395bbcf42f1de837d8bd95aba7f18bea323eb3666f84"
VERSIONS = {"css": "22.3.5", "octicons": "19.44.0", "primitives": "11.10.1"}
CSS = {
    "css": ("dist/box.css", "dist/buttons.css", "dist/labels.css",
            "dist/branch-name.css"),
    "primitives": ("dist/css/functional/spacing/space.css",
                   "dist/css/functional/size/radius.css"),
}
ICONS = {
    "repo": "repo", "users": "people", "logout": "sign-out",
    "arrow": "arrow-right", "chevron": "chevron-right", "down": "chevron-down",
    "branch": "git-branch", "commit": "git-commit", "folder": "file-directory",
    "file": "file", "plus": "plus", "search": "search", "lock": "lock",
    "tag": "tag", "archive": "download", "key": "key", "issue": "issue-opened",
    "done": "issue-closed", "settings": "gear", "pull": "git-pull-request",
    "merged": "git-merge", "comment": "comment-discussion", "menu": "three-bars",
    "info": "info", "readme": "book", "code": "code", "back": "arrow-left",
    "terminal": "terminal", "calendar": "calendar", "account": "person",
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("installed_packages", type=Path, help="Directory holding package-lock.json and node_modules")
    options = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    package_root = options.installed_packages.resolve(strict=True)
    lock = (package_root / "package-lock.json").read_bytes()
    if hashlib.sha256(lock).hexdigest() != NODE_LOCK:
        raise SystemExit("Use the exact reviewed npm lockfile, not a mutable dependency graph")
    packages = package_root / "node_modules/@primer"
    manifest = {}
    css = []
    icons = []
    for name, version in VERSIONS.items():
        package = packages / name
        details = json.loads((package / "package.json").read_bytes())
        if details.get("version") != version or details.get("name") != f"@primer/{name}":
            raise SystemExit("Unexpected Primer package")
        license_ = (package / "LICENSE").read_bytes()
        (root / f"THIRD_PARTY/primer/{name}.MIT.txt").write_bytes(license_)
        manifest[f"@primer/{name}/LICENSE"] = hashlib.sha256(license_).hexdigest()
        for item in CSS.get(name, ()):
            source = (package / item).read_bytes()
            manifest[f"@primer/{name}/{item}"] = hashlib.sha256(source).hexdigest()
            text = re.sub(r"/\*# sourceMappingURL=.*?\*/", "", source.decode("utf-8"))
            if re.search(r"@import\b|url\s*\(", text, re.I):
                raise SystemExit("External or embedded URL not allowed for a static UI primitive")
            css.append(f"/* @primer/{name}@{version}/{item}; MIT */\n{text.strip()}")
    ns = "{http://www.w3.org/2000/svg}"
    for key, name in sorted(ICONS.items()):
        location = f"build/svg/{name}-16.svg"
        raw = (packages / "octicons" / location).read_bytes()
        svg = ET.fromstring(raw)
        if svg.tag != ns + "svg" or svg.attrib.get("viewBox") != "0 0 16 16":
            raise SystemExit("Unsupported pinned Octicon")
        paths = []
        for piece in svg:
            if piece.tag != ns + "path" or set(piece.attrib) - {"d", "fill-rule"}:
                raise SystemExit("Octicon contains an unsupported attribute")
            d = piece.attrib.get("d", "")
            rule = piece.attrib.get("fill-rule")
            if not re.fullmatch(r"[-+.,0-9a-zA-Z ]+", d) or rule not in (None, "evenodd", "nonzero"):
                raise SystemExit("Octicon contains an unsupported path")
            paths.append('<path d="' + d + '"' + (f' fill-rule="{rule}"' if rule else "") + '/>')
        if not paths:
            raise SystemExit("Octicon contains no paths")
        manifest[f"@primer/octicons/{location}"] = hashlib.sha256(raw).hexdigest()
        icons.append(f"    {key!r}: {''.join(paths)!r},")
    (root / "forge-primer.css").write_text("/* Derived from pinned GitHub Primer CSS/Primitives. MIT notices in THIRD_PARTY/primer. */\n"
        "@layer primer {\n" + "\n".join(css) + "\n}\n", encoding="utf-8")
    (root / "forge_octicons.py").write_text('"""Pinned GitHub Octicons paths; MIT notice in THIRD_PARTY/primer."""\n'
        "PATHS = {\n" + "\n".join(icons) + "\n}\n", encoding="utf-8")
    (root / "THIRD_PARTY/primer/SOURCES.sha256").write_text("".join(
        f"{digest}  {name}\n" for name, digest in sorted(manifest.items())), encoding="utf-8")


if __name__ == "__main__":
    main()
