"""Offline source smoke. Does not download or run provider tools or the service."""
import ast
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
if sys.version_info < (3, 11):
    raise SystemExit("Python 3.11+ is required for the source checks.")
for path in sorted(root.rglob("*.py")):
    if not any(part in {".git", ".git-local", ".venv", "__pycache__"} for part in path.relative_to(root).parts):
        ast.parse(path.read_bytes(), filename=str(path.relative_to(root)))
modules = (
    "test_release_assets",
    "test_forge_events", "test_forge_discussions", "test_forge_i18n028",
    "test_forge_issue_i18n029", "test_forge_discussion_i18n029", "test_code_pr_i18n029",
    "test_owner_i18n029.OwnerI18n.test_owner_catalog_has_exact_declared_keys_and_bilingual_text",
)
for name in modules:
    if not (root / (name.split(".", 1)[0] + ".py")).is_file():
        raise SystemExit(f"Missing source smoke test: {name}")
subprocess.run([sys.executable, "-B", "-m", "unittest", "-v", *modules], cwd=root, check=True)
print("Source smoke passed. Native builds, stock Git and ARM deployment are independent gates.")
