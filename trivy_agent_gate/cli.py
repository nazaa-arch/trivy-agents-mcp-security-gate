"""Command-line interface for Trivy-for-Agents Container & MCP Security Gate."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from . import __version__
from .dockerfile_scanner import scan_compose_file, scan_dockerfile_file
from .mcp_auditor import audit_mcp_file
from .models import Finding, GateResult, SEVERITY_ORDER
from .trivy_parser import TrivyExecutionError, parse_trivy_file, parse_trivy_report, run_trivy_scan

VALID_SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def format_text_report(result: GateResult) -> str:
    """Render a human-readable summary of findings and gate verdict."""
    status = "PASS" if result.passed else "BLOCKED"
    counts = result.summary_counts()
    lines = [
        f"Trivy-for-Agents Security Gate: {status}",
        f"Threshold: {result.threshold} | Total findings: {len(result.findings)} | Blocking: {len(result.blocking_findings)}",
        (
            f"Breakdown: CRITICAL={counts['CRITICAL']} HIGH={counts['HIGH']} "
            f"MEDIUM={counts['MEDIUM']} LOW={counts['LOW']} UNKNOWN={counts['UNKNOWN']}"
        ),
    ]

    if result.findings:
        lines.append("")
        # Sort highest severity first
        ordered = sorted(
            result.findings,
            key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.source, f.rule_id),
        )
        for finding in ordered:
            loc = f"{finding.source}:{finding.line}" if finding.line else finding.source
            lines.append(f"[{finding.severity}] {finding.rule_id} ({loc}) - {finding.message}")
            if finding.remediation:
                lines.append(f"  Fix: {finding.remediation}")

    return "\n".join(lines)


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--fail-on",
        choices=VALID_SEVERITIES,
        default="HIGH",
        help="Minimum severity level that blocks execution (default: HIGH).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        dest="output_format",
        help="Output format (default: text).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trivy-agent-gate",
        description=(
            "Zero-dependency CLI security gate for scanning Dockerfiles, "
            "docker-compose manifests, MCP server configs, and Trivy JSON reports."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. dockerfile subcommand
    p_docker = subparsers.add_parser(
        "dockerfile",
        help="Scan a Dockerfile or docker-compose file.",
    )
    p_docker.add_argument("path", help="Path to Dockerfile or docker-compose.yml.")
    _add_common_flags(p_docker)

    # 2. trivy subcommand
    p_trivy = subparsers.add_parser(
        "trivy",
        help="Evaluate a Trivy JSON report or run Trivy via subprocess wrapper.",
    )
    trivy_src = p_trivy.add_mutually_exclusive_group(required=True)
    trivy_src.add_argument("--report", help="Path to an existing Trivy JSON report.")
    trivy_src.add_argument("--target", help="Image or directory target to scan with local `trivy` binary.")
    p_trivy.add_argument(
        "--scan-type",
        choices=("image", "fs", "config", "repo"),
        default="image",
        help="Trivy subcommand when using --target (default: image).",
    )
    p_trivy.add_argument(
        "--trivy-bin",
        default="trivy",
        help="Path to the trivy executable (default: trivy).",
    )
    _add_common_flags(p_trivy)

    # 3. mcp subcommand
    p_mcp = subparsers.add_parser(
        "mcp",
        help="Audit an MCP server configuration JSON file.",
    )
    p_mcp.add_argument("path", help="Path to mcp_config.json.")
    _add_common_flags(p_mcp)

    # 4. gate (unified) subcommand
    p_gate = subparsers.add_parser(
        "gate",
        help="Run a unified security gate across Dockerfile, compose, Trivy, and MCP manifests.",
    )
    p_gate.add_argument("--dockerfile", action="append", default=[], help="Path to a Dockerfile (repeatable).")
    p_gate.add_argument("--compose", action="append", default=[], help="Path to a docker-compose file (repeatable).")
    p_gate.add_argument("--trivy-report", action="append", default=[], help="Path to a Trivy JSON report (repeatable).")
    p_gate.add_argument("--trivy-target", help="Optional target to scan live using the local `trivy` binary.")
    p_gate.add_argument(
        "--scan-type",
        choices=("image", "fs", "config", "repo"),
        default="image",
        help="Trivy scan type when --trivy-target is set (default: image).",
    )
    p_gate.add_argument("--trivy-bin", default="trivy", help="Path to trivy executable.")
    p_gate.add_argument("--mcp-config", action="append", default=[], help="Path to an MCP JSON manifest (repeatable).")
    _add_common_flags(p_gate)

    return parser


def _emit_result(result: GateResult, output_format: str) -> int:
    if output_format == "json":
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(format_text_report(result))
    return result.exit_code


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    findings: list[Finding] = []

    try:
        if args.command == "dockerfile":
            findings.extend(scan_dockerfile_file(args.path))

        elif args.command == "trivy":
            if args.report:
                findings.extend(parse_trivy_file(args.report))
            else:
                report = run_trivy_scan(
                    target=args.target,
                    scan_type=args.scan_type,
                    trivy_bin=args.trivy_bin,
                )
                findings.extend(parse_trivy_report(report, source=args.target))

        elif args.command == "mcp":
            findings.extend(audit_mcp_file(args.path))

        elif args.command == "gate":
            if not (
                args.dockerfile
                or args.compose
                or args.trivy_report
                or args.trivy_target
                or args.mcp_config
            ):
                print(
                    "Error: Provide at least one input (--dockerfile, --compose, --trivy-report, --trivy-target, or --mcp-config).",
                    file=sys.stderr,
                )
                return 1

            for path in args.dockerfile:
                findings.extend(scan_dockerfile_file(path))
            for path in args.compose:
                findings.extend(scan_compose_file(path))
            for path in args.trivy_report:
                findings.extend(parse_trivy_file(path))
            if args.trivy_target:
                report = run_trivy_scan(
                    target=args.trivy_target,
                    scan_type=args.scan_type,
                    trivy_bin=args.trivy_bin,
                )
                findings.extend(parse_trivy_report(report, source=args.trivy_target))
            for path in args.mcp_config:
                findings.extend(audit_mcp_file(path))

    except (OSError, ValueError, json.JSONDecodeError, TrivyExecutionError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    result = GateResult(threshold=args.fail_on, findings=findings)
    return _emit_result(result, args.output_format)


if __name__ == "__main__":
    sys.exit(main())
