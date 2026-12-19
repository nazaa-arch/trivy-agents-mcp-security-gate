"""Trivy JSON vulnerability/misconfiguration/secret parser and optional CLI wrapper."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .models import Finding, GateResult, normalize_severity


class TrivyExecutionError(RuntimeError):
    """Raised when invoking the external `trivy` binary fails."""


def parse_trivy_report(report: dict[str, Any], source: str = "trivy-report.json") -> list[Finding]:
    """Parse a Trivy JSON report dictionary into normalized Finding objects."""
    if not isinstance(report, dict):
        raise ValueError("Trivy report must be a JSON object.")

    findings: list[Finding] = []
    results = report.get("Results") or []
    if not isinstance(results, list):
        raise ValueError("Trivy report 'Results' field must be a list.")

    for entry in results:
        if not isinstance(entry, dict):
            continue
        target = str(entry.get("Target") or source)

        # 1. Vulnerabilities
        for vuln in entry.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("VulnerabilityID") or "UNKNOWN-CVE")
            pkg_name = str(vuln.get("PkgName") or "unknown-pkg")
            installed = str(vuln.get("InstalledVersion") or "")
            fixed = str(vuln.get("FixedVersion") or "")
            title = str(vuln.get("Title") or vuln.get("Description") or "Vulnerability detected")
            severity = normalize_severity(vuln.get("Severity"))
            remediation = (
                f"Upgrade '{pkg_name}' from {installed} to {fixed}."
                if fixed
                else f"Review '{pkg_name}' ({installed}) for vendor patches or mitigations."
            )
            findings.append(
                Finding(
                    rule_id=f"TRIVY-VULN:{vuln_id}",
                    severity=severity,
                    category="trivy",
                    source=f"{source} ({target})",
                    message=f"{vuln_id} in {pkg_name}@{installed}: {title}",
                    remediation=remediation,
                    metadata={
                        "vulnerability_id": vuln_id,
                        "pkg_name": pkg_name,
                        "installed_version": installed,
                        "fixed_version": fixed,
                    },
                )
            )

        # 2. Misconfigurations
        for misconf in entry.get("Misconfigurations") or []:
            if not isinstance(misconf, dict):
                continue
            status = str(misconf.get("Status") or "FAIL").upper()
            if status == "PASS":
                continue
            misc_id = str(misconf.get("ID") or "MISCONF")
            title = str(misconf.get("Title") or misconf.get("Message") or "Misconfiguration detected")
            severity = normalize_severity(misconf.get("Severity"))
            resolution = misconf.get("Resolution")
            findings.append(
                Finding(
                    rule_id=f"TRIVY-MISCONF:{misc_id}",
                    severity=severity,
                    category="trivy",
                    source=f"{source} ({target})",
                    message=f"{misc_id}: {title}",
                    remediation=str(resolution) if resolution else None,
                )
            )

        # 3. Secrets
        for secret in entry.get("Secrets") or []:
            if not isinstance(secret, dict):
                continue
            rule_id = str(secret.get("RuleID") or "SECRET")
            title = str(secret.get("Title") or "Secret detected")
            severity = normalize_severity(secret.get("Severity") or "CRITICAL")
            start_line = secret.get("StartLine")
            findings.append(
                Finding(
                    rule_id=f"TRIVY-SECRET:{rule_id}",
                    severity=severity,
                    category="trivy",
                    source=f"{source} ({target})",
                    line=int(start_line) if isinstance(start_line, int) else None,
                    message=f"{rule_id}: {title}",
                    remediation="Revoke the exposed secret and remove it from container layers or source files.",
                )
            )

    return findings


def parse_trivy_file(path: str | Path) -> list[Finding]:
    """Load and parse a Trivy JSON report file from disk."""
    file_path = Path(path)
    data = json.loads(file_path.read_text(encoding="utf-8"))
    return parse_trivy_report(data, source=str(file_path))


def evaluate_trivy_report(
    report: dict[str, Any],
    threshold: str = "HIGH",
    source: str = "trivy-report.json",
) -> GateResult:
    """Parse a Trivy JSON report and evaluate it against a severity threshold."""
    findings = parse_trivy_report(report, source=source)
    return GateResult(threshold=threshold, findings=findings)


def run_trivy_scan(
    target: str,
    scan_type: str = "image",
    trivy_bin: str = "trivy",
    timeout: int = 120,
    extra_args: list[str] | None = None,
) -> dict[str, Any]:
    """Invoke the local `trivy` binary in JSON mode and return the parsed report.

    Args:
        target: Image name, filesystem path, or config directory to scan.
        scan_type: Trivy subcommand (`image`, `fs`, `config`, `repo`).
        trivy_bin: Executable name or path for Trivy.
        timeout: Subprocess timeout in seconds.
        extra_args: Optional additional flags forwarded to Trivy.
    """
    allowed_scan_types = {"image", "fs", "config", "repo"}
    if scan_type not in allowed_scan_types:
        raise ValueError(f"Unsupported scan_type '{scan_type}'. Expected one of {sorted(allowed_scan_types)}.")

    resolved_bin = shutil.which(trivy_bin) or trivy_bin
    cmd = [resolved_bin, scan_type, "--format", "json", "--quiet"]
    if extra_args:
        cmd.extend(extra_args)
    cmd.append(target)

    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise TrivyExecutionError(
            f"Trivy binary '{trivy_bin}' was not found on PATH. Install Trivy or supply --report <file.json>."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise TrivyExecutionError(
            f"Trivy scan timed out after {timeout}s for target '{target}'."
        ) from exc

    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip()
        raise TrivyExecutionError(
            f"Trivy exited with status {completed.returncode}: {stderr or 'unknown error'}"
        )

    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise TrivyExecutionError(
            f"Failed to parse JSON output from Trivy: {exc}"
        ) from exc
