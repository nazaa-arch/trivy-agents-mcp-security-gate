"""Unit tests for Dockerfile/compose scanner, Trivy parser, and MCP auditor."""

from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from trivy_agent_gate.dockerfile_scanner import (
    scan_compose_content,
    scan_dockerfile_content,
    scan_dockerfile_file,
)
from trivy_agent_gate.mcp_auditor import audit_mcp_config, audit_mcp_file
from trivy_agent_gate.trivy_parser import (
    TrivyExecutionError,
    evaluate_trivy_report,
    parse_trivy_file,
    parse_trivy_report,
    run_trivy_scan,
)

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


class TestDockerfileScanner(unittest.TestCase):
    def test_unsafe_dockerfile_example_flags_all_rules(self) -> None:
        findings = scan_dockerfile_file(EXAMPLES_DIR / "Dockerfile.unsafe")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("DOCKER-001", rule_ids)  # :latest
        self.assertIn("DOCKER-002", rule_ids)  # USER root
        self.assertIn("DOCKER-003", rule_ids)  # curl | sh
        self.assertIn("DOCKER-004", rule_ids)  # hardcoded secret

    def test_safe_dockerfile_passes_with_zero_findings(self) -> None:
        safe_df = """
        FROM python:3.12.7-slim
        WORKDIR /app
        ENV APP_ENV=production
        ENV API_KEY=${API_KEY}
        COPY . /app
        RUN adduser --disabled-password --gecos "" appuser
        USER appuser
        CMD ["python", "app.py"]
        """
        findings = scan_dockerfile_content(safe_df)
        self.assertEqual(findings, [])

    def test_missing_user_and_untagged_image(self) -> None:
        df = """
        FROM alpine
        RUN echo "hello"
        """
        findings = scan_dockerfile_content(df)
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(rule_ids, {"DOCKER-001", "DOCKER-002"})

    def test_sha256_digest_is_considered_pinned(self) -> None:
        df = """
        FROM python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
        USER 10001
        """
        findings = scan_dockerfile_content(df)
        self.assertEqual(findings, [])

    def test_compose_detects_privileged_socket_latest_and_secret(self) -> None:
        compose = """
        services:
          agent:
            image: myorg/agent:latest
            privileged: true
            volumes:
              - /var/run/docker.sock:/var/run/docker.sock
            environment:
              - AGENT_API_KEY=super-secret-inline-value
        """
        findings = scan_compose_content(compose)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("DOCKER-001", rule_ids)
        self.assertIn("DOCKER-004", rule_ids)
        self.assertIn("DOCKER-005", rule_ids)
        self.assertIn("DOCKER-006", rule_ids)


class TestTrivyParser(unittest.TestCase):
    def test_parse_example_trivy_report(self) -> None:
        findings = parse_trivy_file(EXAMPLES_DIR / "trivy_report.json")
        self.assertEqual(len(findings), 4)
        severities = [f.severity for f in findings]
        self.assertIn("CRITICAL", severities)
        self.assertIn("HIGH", severities)
        self.assertIn("MEDIUM", severities)

    def test_evaluate_trivy_threshold(self) -> None:
        report = {
            "Results": [
                {
                    "Target": "app",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2025-0001",
                            "PkgName": "libfoo",
                            "InstalledVersion": "1.0.0",
                            "Severity": "MEDIUM",
                            "Title": "Medium issue",
                        }
                    ],
                }
            ]
        }
        high_gate = evaluate_trivy_report(report, threshold="HIGH")
        self.assertTrue(high_gate.passed)
        self.assertEqual(high_gate.exit_code, 0)

        med_gate = evaluate_trivy_report(report, threshold="MEDIUM")
        self.assertFalse(med_gate.passed)
        self.assertEqual(med_gate.exit_code, 1)

    def test_parse_trivy_secrets_and_passing_misconfig_ignored(self) -> None:
        report = {
            "Results": [
                {
                    "Target": "config.py",
                    "Misconfigurations": [
                        {"ID": "DS001", "Title": "Passed check", "Severity": "HIGH", "Status": "PASS"},
                    ],
                    "Secrets": [
                        {"RuleID": "generic-api-key", "Title": "Generic API Key", "Severity": "CRITICAL", "StartLine": 12}
                    ],
                }
            ]
        }
        findings = parse_trivy_report(report)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "TRIVY-SECRET:generic-api-key")
        self.assertEqual(findings[0].line, 12)

    def test_run_trivy_scan_subprocess_wrapper(self) -> None:
        fake_stdout = json.dumps({"Results": []})
        completed = subprocess.CompletedProcess(
            args=["trivy", "image", "--format", "json", "--quiet", "alpine:3.20"],
            returncode=0,
            stdout=fake_stdout,
            stderr="",
        )
        with patch("trivy_agent_gate.trivy_parser.subprocess.run", return_value=completed) as mock_run:
            data = run_trivy_scan("alpine:3.20", scan_type="image")
            self.assertEqual(data, {"Results": []})
            mock_run.assert_called_once()

    def test_run_trivy_scan_missing_binary_raises(self) -> None:
        with patch("trivy_agent_gate.trivy_parser.subprocess.run", side_effect=FileNotFoundError):
            with self.assertRaises(TrivyExecutionError):
                run_trivy_scan("alpine:3.20", trivy_bin="nonexistent-trivy-bin")


class TestMcpAuditor(unittest.TestCase):
    def test_example_mcp_config_flags_all_categories(self) -> None:
        findings = audit_mcp_file(EXAMPLES_DIR / "mcp_config.json")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("MCP-001", rule_ids)  # dangerous shell / privileged / docker.sock
        self.assertIn("MCP-002", rule_ids)  # unpinned npx & docker :latest
        self.assertIn("MCP-003", rule_ids)  # hardcoded secret

    def test_safe_mcp_config_passes(self) -> None:
        safe_config = {
            "mcpServers": {
                "filesystem": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/workspace"],
                    "env": {
                        "API_TOKEN": "${API_TOKEN}"
                    },
                },
                "container-tool": {
                    "command": "docker",
                    "args": ["run", "--rm", "-i", "mcp/git:1.4.0"],
                },
            }
        }
        findings = audit_mcp_config(safe_config)
        self.assertEqual(findings, [])

    def test_token_prefix_leaked_in_args(self) -> None:
        synthetic_token = "sk-" + "syntheticDemoToken123456"
        config = {
            "mcpServers": {
                "leaky": {
                    "command": "node",
                    "args": ["server.js", "--token", synthetic_token],
                }
            }
        }
        findings = audit_mcp_config(config)
        self.assertTrue(any(f.rule_id == "MCP-003" for f in findings))


if __name__ == "__main__":
    unittest.main()
