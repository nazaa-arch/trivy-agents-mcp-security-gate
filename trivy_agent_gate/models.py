"""Shared data models and severity ordering for Trivy-for-Agents Security Gate."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER: dict[str, int] = {
    "UNKNOWN": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def normalize_severity(severity: str | None) -> str:
    """Normalize a severity string to an uppercase canonical level."""
    if not severity:
        return "UNKNOWN"
    upper = str(severity).strip().upper()
    return upper if upper in SEVERITY_ORDER else "UNKNOWN"


def severity_meets_threshold(severity: str, threshold: str) -> bool:
    """Return True if severity is at or above the configured threshold."""
    sev_rank = SEVERITY_ORDER[normalize_severity(severity)]
    thresh_rank = SEVERITY_ORDER[normalize_severity(threshold)]
    return sev_rank >= thresh_rank


@dataclass(frozen=True)
class Finding:
    """Represents a single security policy violation or vulnerability."""

    rule_id: str
    severity: str
    category: str
    source: str
    message: str
    line: int | None = None
    remediation: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "severity", normalize_severity(self.severity))

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        data = asdict(self)
        if not data["metadata"]:
            data.pop("metadata")
        if data["line"] is None:
            data.pop("line")
        if data["remediation"] is None:
            data.pop("remediation")
        return data


@dataclass
class GateResult:
    """Aggregated evaluation result across one or more scanners."""

    threshold: str
    findings: list[Finding] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.threshold = normalize_severity(self.threshold)

    @property
    def blocking_findings(self) -> list[Finding]:
        return [
            f for f in self.findings if severity_meets_threshold(f.severity, self.threshold)
        ]

    @property
    def passed(self) -> bool:
        return len(self.blocking_findings) == 0

    @property
    def exit_code(self) -> int:
        return 0 if self.passed else 1

    def summary_counts(self) -> dict[str, int]:
        counts = {level: 0 for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": "PASS" if self.passed else "BLOCKED",
            "exit_code": self.exit_code,
            "threshold": self.threshold,
            "total_findings": len(self.findings),
            "blocking_findings": len(self.blocking_findings),
            "counts": self.summary_counts(),
            "findings": [f.to_dict() for f in self.findings],
        }
