from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .log_analyzer import analyze_log
from .secret_scanner import scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hacking-tools",
        description="Local-first defensive security analysis.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    log_parser = subparsers.add_parser("analyze-log", help="Summarize a local log file.")
    log_parser.add_argument("path", type=Path)
    log_parser.add_argument("--failed-minimum", type=int, default=1)
    log_parser.add_argument("--json", action="store_true", dest="json_output")

    secret_parser = subparsers.add_parser("scan-secrets", help="Scan local files for likely secrets.")
    secret_parser.add_argument("path", nargs="?", default=Path("."), type=Path)
    secret_parser.add_argument("--json", action="store_true", dest="json_output")

    return parser


def print_report(report: dict, json_output: bool) -> None:
    if json_output:
        print(json.dumps(report, indent=2))
        return

    for key, value in report.items():
        if isinstance(value, dict):
            print(f"{key}:")
            for item_key, item_value in value.items():
                print(f"  {item_key}: {item_value}")
        else:
            print(f"{key}: {value}")


def print_findings(findings: list[dict], json_output: bool) -> None:
    if json_output:
        print(json.dumps(findings, indent=2))
        return

    if not findings:
        print("No likely secrets found.")
        return

    for finding in findings:
        print(f"{finding['path']}:{finding['line']}: {finding['type']}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "analyze-log":
            report = analyze_log(args.path, args.failed_minimum)
            print_report(report, args.json_output)
        elif args.command == "scan-secrets":
            findings = scan_path(args.path)
            print_findings(findings, args.json_output)
    except (FileNotFoundError, PermissionError, IsADirectoryError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
