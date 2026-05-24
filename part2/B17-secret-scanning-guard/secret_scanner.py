"""Small defensive secret-scanning guard inspired by push-protection tools.
It scans text files for common hardcoded secret patterns and high-entropy tokens.
"""
from __future__ import annotations

import math
import re
import sys
from pathlib import Path

PATTERNS = {
    "AWS access key style token": re.compile(r"AKIA[0-9A-Z]{16}"),
    "GitHub token style string": re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}"),
    "generic assignment of secret/password/api key": re.compile(
        r"(?i)(password|passwd|secret|api[_-]?key|token)\s*=\s*['\"][^'\"]{8,}['\"]"
    ),
}

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules"}
TEXT_SUFFIXES = {".py", ".js", ".ts", ".json", ".yml", ".yaml", ".md", ".txt", ".env", ".csv"}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {char: value.count(char) for char in set(value)}
    return -sum((count / len(value)) * math.log2(count / len(value)) for count in counts.values())


def is_text_candidate(path: Path) -> bool:
    return path.is_file() and (path.suffix in TEXT_SUFFIXES or path.name == ".env")


def iter_files(root: Path):
    """Yield a single file or all relevant text files under a directory."""
    if root.is_file():
        if is_text_candidate(root):
            yield root
        return

    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if is_text_candidate(path):
            yield path


def scan_file(path: Path):
    findings = []
    try:
        text = path.read_text(errors="ignore")
    except OSError:
        return findings

    for line_no, line in enumerate(text.splitlines(), start=1):
        for name, pattern in PATTERNS.items():
            if pattern.search(line):
                findings.append((str(path), line_no, name, line.strip()))
        for token in re.findall(r"[A-Za-z0-9_\-]{24,}", line):
            if shannon_entropy(token) >= 4.2:
                findings.append((str(path), line_no, "high entropy token", token[:8] + "..."))
    return findings


def main() -> int:
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    findings = []
    for path in iter_files(root):
        findings.extend(scan_file(path))

    if not findings:
        print("PASS: no likely secrets found")
        return 0

    print("FAIL: likely secrets found")
    for file, line_no, kind, preview in findings:
        print(f"{file}:{line_no}: {kind}: {preview}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
