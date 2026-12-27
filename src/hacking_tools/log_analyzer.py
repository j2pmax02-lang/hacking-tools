from __future__ import annotations

import re
from collections import Counter
from pathlib import Path


FAILED_PATTERNS = (
    re.compile(r"(?i)\b(?:failed password|authentication failure|login failed|invalid user)\b"),
)
HTTP_ERROR_PATTERN = re.compile(r'"(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE)\b[^"]*" \b(4|5)\d{2}\b')
IP_PATTERN = re.compile(
    r"(?<![\d.])(?:"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\."
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\."
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\."
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
    r")(?![\d.])"
)


def analyze_log(path: Path, failed_minimum: int = 1) -> dict:
    if failed_minimum < 1:
        raise ValueError("failed_minimum must be at least 1")

    line_count = 0
    failed_auth_lines = 0
    http_4xx = 0
    http_5xx = 0
    source_ips: Counter[str] = Counter()

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line_count += 1

            if any(pattern.search(line) for pattern in FAILED_PATTERNS):
                failed_auth_lines += 1
                for address in set(IP_PATTERN.findall(line)):
                    source_ips[address] += 1

            if HTTP_ERROR_PATTERN.search(line):
                status = HTTP_ERROR_PATTERN.search(line).group(1)
                if status == "4":
                    http_4xx += 1
                else:
                    http_5xx += 1

    repeated_failures = {
        address: count
        for address, count in source_ips.items()
        if count >= failed_minimum
    }

    return {
        "path": str(path),
        "line_count": line_count,
        "failed_authentication_lines": failed_auth_lines,
        "http_4xx_lines": http_4xx,
        "http_5xx_lines": http_5xx,
        "repeated_failed_authentication_ips": dict(
            sorted(repeated_failures.items(), key=lambda item: (-item[1], item[0]))
        ),
    }
