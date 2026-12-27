from __future__ import annotations

import re
from pathlib import Path


SKIPPED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
}

PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("password_assignment", re.compile(r"(?i)\b(?:password|passwd|pwd)\b\s*[:=]\s*[^\s'\";,]{8,}")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("generic_token", re.compile(r"(?i)\b(?:api[_-]?key|auth[_-]?token|access[_-]?token)\b\s*[:=]\s*[A-Za-z0-9._-]{16,}")),
)


def scan_path(root: Path, max_bytes: int = 5 * 1024 * 1024) -> list[dict]:
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")

    files = [root] if root.is_file() else sorted(
        path
        for path in root.rglob("*")
        if path.is_file() and not any(part in SKIPPED_DIRS or part.startswith(".") for part in path.parts)
    )

    findings: list[dict] = []
    for path in files:
        if path.stat().st_size > max_bytes:
            continue
        try:
            data = path.read_bytes()
        except (PermissionError, OSError):
            continue
        if b"\0" in data:
            continue

        text = data.decode("utf-8", errors="replace")
        for line_number, line in enumerate(text.splitlines(), start=1):
            for name, pattern in PATTERNS:
                if pattern.search(line):
                    findings.append({
                        "path": str(path),
                        "line": line_number,
                        "type": name,
                    })

    return findings
