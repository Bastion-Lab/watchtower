"""Command-line interface for Watchtower."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from watchtower import __version__
from watchtower.scanner import WatchtowerReport, WatchtowerScanner

SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _render_table(report: WatchtowerReport) -> str:
    lines: List[str] = [
        f"Watchtower AI Inventory Scan: {report.target_path}",
        f"Grade: {report.safety_rating} | Posture: {report.posture_score}/100 | Risk: {report.risk_score}/100",
        report.summary,
        "",
    ]
    if not report.assets:
        lines.append("No AI assets or risks detected.")
        return "\n".join(lines)

    header = f"{'ID':<12} {'SEVERITY':<9} {'CATEGORY':<20} {'LOCATION':<34} NAME"
    lines.append(header)
    lines.append("-" * max(len(header), 86))
    for asset in report.assets:
        loc = f"{asset.file_path}:{asset.line}" if asset.line else asset.file_path
        if len(loc) > 33:
            loc = "..." + loc[-30:]
        lines.append(f"{asset.id:<12} {asset.severity:<9} {asset.category:<20} {loc:<34} {asset.name}")
    return "\n".join(lines)


def _exceeds_threshold(report: WatchtowerReport, fail_on: str) -> bool:
    min_rank = SEVERITY_RANK[fail_on.upper()]
    return any(SEVERITY_RANK.get(a.severity, 0) >= min_rank for a in report.assets)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="watchtower",
        description="Zero-dependency scanner for Shadow AI, model checkpoints, MCP configs, and hardcoded AI secrets.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command")
    scan_p = sub.add_parser("scan", help="Scan a directory or file for AI assets and risks.")
    scan_p.add_argument("path", nargs="?", default=".", help="Directory or file path to scan (default: .)")
    scan_p.add_argument(
        "--format",
        choices=("table", "json", "sarif"),
        default="table",
        help="Output format (default: table)",
    )
    scan_p.add_argument("--output", "-o", default=None, help="Optional output file path.")
    scan_p.add_argument(
        "--fail-on",
        type=str.upper,
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        default=None,
        help="Exit with code 2 if any finding meets or exceeds this severity.",
    )
    scan_p.add_argument(
        "--max-files",
        type=int,
        default=2500,
        help="Maximum number of files to scan (default: 2500)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "scan":
        if args.max_files < 1:
            print("error: --max-files must be at least 1", file=sys.stderr)
            return 1

        scanner = WatchtowerScanner()
        try:
            report = scanner.scan(target_path=args.path, max_files=args.max_files)
        except FileNotFoundError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

        if args.format == "json":
            rendered = json.dumps(report.to_dict(), indent=2)
        elif args.format == "sarif":
            rendered = json.dumps(report.to_sarif(tool_version=__version__), indent=2)
        else:
            rendered = _render_table(report)

        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8") as f:
                    f.write(rendered + "\n")
            except OSError as exc:
                print(f"error: failed to write output file '{args.output}': {exc}", file=sys.stderr)
                return 1
        else:
            print(rendered)

        if args.fail_on and _exceeds_threshold(report, args.fail_on):
            return 2
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
