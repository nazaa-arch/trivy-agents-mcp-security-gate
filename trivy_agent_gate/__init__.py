"""Trivy-for-Agents Container & MCP Security Gate."""

from .dockerfile_scanner import (
    scan_compose_content,
    scan_compose_file,
    scan_dockerfile_content,
    scan_dockerfile_file,
)
from .mcp_auditor import audit_mcp_config, audit_mcp_file
from .models import Finding, GateResult, SEVERITY_ORDER, normalize_severity, severity_meets_threshold
from .trivy_parser import (
    TrivyExecutionError,
    evaluate_trivy_report,
    parse_trivy_file,
    parse_trivy_report,
    run_trivy_scan,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "Finding",
    "GateResult",
    "SEVERITY_ORDER",
    "normalize_severity",
    "severity_meets_threshold",
    "scan_dockerfile_content",
    "scan_dockerfile_file",
    "scan_compose_content",
    "scan_compose_file",
    "parse_trivy_report",
    "parse_trivy_file",
    "evaluate_trivy_report",
    "run_trivy_scan",
    "TrivyExecutionError",
    "audit_mcp_config",
    "audit_mcp_file",
]
