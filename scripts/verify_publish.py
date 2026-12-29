#!/usr/bin/env python3
"""Fail the build if anything private or unlicensed would be published.

The check runs over exactly what git would commit (so .gitignore is part of
the test), not over the working tree - walking runs/ on a slow mount was both
slow and misleading.

    python3 scripts/verify_publish.py
    exit 0 = clean, 1 = something forbidden is present
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FORBIDDEN_PATHS = [
    (re.compile(r"^targets/"), "targets/ (labs and project copies)"),
    (re.compile(r"^runs/"), "runs/ (run output)"),
    (re.compile(r"/evidence/"), "evidence/ (artifacts)"),
    (re.compile(r"^node_modules/"), "node_modules/"),
    (re.compile(r"__pycache__/"), "__pycache__/"),
    (re.compile(r"^\.venv/"), ".venv/"),
]
FORBIDDEN_FILES = [
    (re.compile(r"(^|/)\.env(\..*)?$"), ".env or .env.*"),
    (re.compile(r"\.(zip|tgz|tar|tar\.gz|7z)$"), "archive"),
    (re.compile(r"\.(png|jpe?g|webp)$"), "screenshot/image"),
    (re.compile(r"\.(pem|key|p12)$"), "key material"),
]
FORBIDDEN_TEXT = re.compile(
    r"RASEEDNOW_PAYMENT|GOOGLE_CLIENT_SECRET|ALU_API_KEY|sevenx|axtro|g2bulk",
    re.IGNORECASE)
# The old project name may only survive as a provenance line in NOTICE.
OLD_NAME = re.compile("code" + "duel", re.IGNORECASE)  # split so this file is not a hit
OLD_NAME_ALLOWED = {"NOTICE"}
REQUIRED = ("LICENSE", "NOTICE", "README.md", "INDEX.md", "CONTRIBUTING.md", "SECURITY.md",
            "knowledge/skills-library/index.json")


def staged_files() -> list[str]:
    out = subprocess.run(["git", "add", "-A", "-n"], cwd=ROOT, capture_output=True, text=True)
    files = []
    for line in out.stdout.splitlines():
        if line.startswith("add '"):
            files.append(line[5:-1])
    return files


def main() -> int:
    files = staged_files()
    problems: list[str] = []
    for rel in files:
        for pattern, label in FORBIDDEN_PATHS:
            if pattern.search(rel):
                problems.append(f"forbidden path ({label}): {rel}")
        for pattern, label in FORBIDDEN_FILES:
            if pattern.search(rel):
                problems.append(f"forbidden file ({label}): {rel}")
        if rel == "scripts/verify_publish.py":
            continue  # this file names the patterns it forbids
        if rel.endswith((".py", ".md", ".json", ".txt", ".sh", ".cjs", ".js")):
            try:
                with open(os.path.join(ROOT, rel), "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            for match in FORBIDDEN_TEXT.finditer(text):
                problems.append(f"forbidden text '{match.group(0)}' in {rel}")
            if rel not in OLD_NAME_ALLOWED:
                for match in OLD_NAME.finditer(text):
                    problems.append(f"old project name '{match.group(0)}' in {rel}")

    skills = 0
    sources: set[str] = set()
    index_path = os.path.join(ROOT, "knowledge", "skills-library", "index.json")
    if os.path.exists(index_path):
        with open(index_path, "r", encoding="utf-8") as fh:
            index = json.load(fh)
        vendored = [s for s in index.get("skills", []) if s.get("vendored")]
        skills = len(vendored)
        sources = {s.get("source_repo", "") for s in vendored}
        for entry in vendored:
            if not entry.get("license"):
                problems.append(f"vendored skill without license: {entry.get('id')}")
    for required in REQUIRED:
        if not os.path.exists(os.path.join(ROOT, required)):
            problems.append(f"missing {required}")

    print(f"files that would be published: {len(files)}")
    print(f"vendored skills: {skills} from {len(sources)} sources")
    if problems:
        print(f"FAIL: {len(problems)} problem(s)")
        for problem in problems[:40]:
            print("  -", problem)
        return 1
    print("PASS: nothing forbidden found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
