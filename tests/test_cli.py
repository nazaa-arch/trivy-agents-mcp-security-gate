"""CLI integration tests for trivy-agent-gate."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from trivy_agent_gate.cli import main

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


class TestCli(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_dockerfile_subcommand_blocks_unsafe(self) -> None:
        code, stdout, stderr = self._run_cli(
            ["dockerfile", str(EXAMPLES_DIR / "Dockerfile.unsafe"), "--format", "json"]
        )
        self.assertEqual(code, 1)
        self.assertEqual(stderr, "")
        payload = json.loads(stdout)
        self.assertEqual(payload["status"], "BLOCKED")
        self.assertGreaterEqual(payload["blocking_findings"], 4)

    def test_trivy_subcommand_report_blocks_on_high(self) -> None:
        code, stdout, _ = self._run_cli(
            ["trivy", "--report", str(EXAMPLES_DIR / "trivy_report.json"), "--fail-on", "HIGH"]
        )
        self.assertEqual(code, 1)
        self.assertIn("BLOCKED", stdout)
        self.assertIn("CVE-2024-3094", stdout)

    def test_trivy_subcommand_wrapper_passes_clean_report(self) -> None:
        with patch("trivy_agent_gate.cli.run_trivy_scan", return_value={"Results": []}):
            code, stdout, _ = self._run_cli(
                ["trivy", "--target", "python:3.12-slim", "--scan-type", "image", "--format", "json"]
            )
        self.assertEqual(code, 0)
        payload = json.loads(stdout)
        self.assertEqual(payload["status"], "PASS")
        self.assertEqual(payload["total_findings"], 0)

    def test_mcp_subcommand_blocks_unsafe(self) -> None:
        code, stdout, _ = self._run_cli(
            ["mcp", str(EXAMPLES_DIR / "mcp_config.json"), "--format", "json"]
        )
        self.assertEqual(code, 1)
        payload = json.loads(stdout)
        self.assertEqual(payload["status"], "BLOCKED")
        self.assertGreaterEqual(payload["blocking_findings"], 4)

    def test_gate_subcommand_combines_all_scanners(self) -> None:
        code, stdout, _ = self._run_cli(
            [
                "gate",
                "--dockerfile",
                str(EXAMPLES_DIR / "Dockerfile.unsafe"),
                "--trivy-report",
                str(EXAMPLES_DIR / "trivy_report.json"),
                "--mcp-config",
                str(EXAMPLES_DIR / "mcp_config.json"),
                "--format",
                "json",
            ]
        )
        self.assertEqual(code, 1)
        payload = json.loads(stdout)
        self.assertEqual(payload["status"], "BLOCKED")
        categories = {f["category"] for f in payload["findings"]}
        self.assertEqual(categories, {"dockerfile", "trivy", "mcp"})

    def test_gate_subcommand_passes_clean_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            df = tmp_dir / "Dockerfile"
            df.write_text("FROM python:3.12.7-slim\nUSER 10001\n", encoding="utf-8")

            trivy_json = tmp_dir / "trivy.json"
            trivy_json.write_text(json.dumps({"Results": []}), encoding="utf-8")

            mcp_json = tmp_dir / "mcp.json"
            mcp_json.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "safe": {
                                "command": "npx",
                                "args": ["-y", "@modelcontextprotocol/server-memory@0.6.2"],
                                "env": {"API_KEY": "${API_KEY}"},
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

            code, stdout, stderr = self._run_cli(
                [
                    "gate",
                    "--dockerfile",
                    str(df),
                    "--trivy-report",
                    str(trivy_json),
                    "--mcp-config",
                    str(mcp_json),
                    "--fail-on",
                    "HIGH",
                ]
            )
            self.assertEqual(code, 0)
            self.assertEqual(stderr, "")
            self.assertIn("PASS", stdout)

    def test_gate_requires_at_least_one_input(self) -> None:
        code, _, stderr = self._run_cli(["gate"])
        self.assertEqual(code, 1)
        self.assertIn("Provide at least one input", stderr)


if __name__ == "__main__":
    unittest.main()
