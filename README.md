# Trivy-for-Agents Container & MCP Security Gate

[![CI](https://github.com/firmansyahnaza/trivy-agents-mcp-security-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/firmansyahnaza/trivy-agents-mcp-security-gate/actions/workflows/ci.yml)
[![Update](https://img.shields.io/badge/Update-2026--12--19-blue.svg)](#changelog)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A zero-dependency Python 3.10+ CLI security gate designed to inspect **Dockerfiles**, **docker-compose manifests**, **Model Context Protocol (MCP) server configurations**, and **Trivy JSON reports** to block high-risk containers and MCP tools before an AI agent launches them.

## Features

- **Zero Runtime Dependencies**: Built strictly with the Python standard library (`json`, `re`, `argparse`, `subprocess`, `dataclasses`, `pathlib`).
- **Dockerfile & Compose Policy Engine**: Catches unpinned `:latest` images, root container execution, `curl | sh` pipes, hardcoded secrets, `privileged: true`, and host Docker socket mounts.
- **Trivy JSON Parser & Wrapper**: Evaluates Trivy JSON reports (vulnerabilities, misconfigurations, secrets) against a configurable severity gate (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and optionally invokes the local `trivy` binary directly.
- **MCP Server Manifest Auditor**: Scans `mcpServers` configs for dangerous shell flags/commands, unpinned `npx` packages or `docker` images, and plaintext credential leaks in `env`/`args`.
- **CI & Agent-Ready Exit Codes**: Returns deterministic exit codes (`0` = PASS, `1` = BLOCKED) with human-readable or JSON output.

## Quick Start

Run directly without installing any third-party packages:

```bash
# Run the unified security gate across all artifacts
python -m trivy_agent_gate gate \
  --dockerfile examples/Dockerfile.unsafe \
  --trivy-report examples/trivy_report.json \
  --mcp-config examples/mcp_config.json \
  --fail-on HIGH
```

Or install in editable mode to use the `trivy-agent-gate` console script:

```bash
pip install -e .
trivy-agent-gate --help
```

## Subcommands & Usage

### 1. Unified Gate (`gate`)

Combines Dockerfile/compose, Trivy JSON, and MCP config scans into a single pass/fail decision:

```bash
trivy-agent-gate gate \
  --dockerfile ./Dockerfile \
  --compose ./docker-compose.yml \
  --trivy-report ./trivy-report.json \
  --mcp-config ./mcp_config.json \
  --fail-on HIGH \
  --format json
```

### 2. Scan Dockerfile / Compose (`dockerfile`)

```bash
trivy-agent-gate dockerfile examples/Dockerfile.unsafe --fail-on HIGH
trivy-agent-gate dockerfile docker-compose.yml --fail-on MEDIUM
```

### 3. Parse Trivy JSON or Wrap Trivy CLI (`trivy`)

Evaluate an existing Trivy JSON report:

```bash
trivy-agent-gate trivy --report examples/trivy_report.json --fail-on HIGH
```

Run `trivy` via subprocess wrapper and immediately enforce the gate:

```bash
# Scans a container image using local `trivy` binary
trivy-agent-gate trivy --target python:3.11-slim --scan-type image --fail-on CRITICAL

# Scans a local filesystem directory
trivy-agent-gate trivy --target . --scan-type fs --fail-on HIGH
```

### 4. Audit MCP Server Manifest (`mcp`)

```bash
trivy-agent-gate mcp examples/mcp_config.json --fail-on HIGH
```

## Policy Rules

### Dockerfile & Compose (`DOCKER-*`)

| Rule ID | Severity | Description |
| :--- | :--- | :--- |
| `DOCKER-001` | `HIGH` | Base image uses `:latest` tag or omits an explicit version/digest pin. |
| `DOCKER-002` | `HIGH` | Container explicitly runs as `USER root` / `USER 0`, or omits a non-root `USER` instruction. |
| `DOCKER-003` | `CRITICAL` | Remote script piped directly into a shell (`curl ... \| sh`, `wget ... \| bash`). |
| `DOCKER-004` | `CRITICAL` | Hardcoded secret or credential detected in `ENV`, `ARG`, or compose `environment`. |
| `DOCKER-005` | `CRITICAL` | Privileged container mode (`privileged: true`) detected in compose/manifest. |
| `DOCKER-006` | `HIGH` | Host Docker socket (`/var/run/docker.sock`) mounted into container. |

### Trivy Report Gate (`TRIVY-*`)

| Rule ID | Severity | Description |
| :--- | :--- | :--- |
| `TRIVY-VULN` | Reported | Vulnerability finding from Trivy `Results[].Vulnerabilities[]`. |
| `TRIVY-MISCONF` | Reported | Misconfiguration finding from Trivy `Results[].Misconfigurations[]`. |
| `TRIVY-SECRET` | Reported | Secret leak finding from Trivy `Results[].Secrets[]`. |

### MCP Server Manifest (`MCP-*`)

| Rule ID | Severity | Description |
| :--- | :--- | :--- |
| `MCP-001` | `CRITICAL` | Dangerous shell command or execution argument (e.g., `sh -c`, `bash -c`, `rm -rf`, `sudo`, `--privileged`, `curl \| sh`). |
| `MCP-002` | `HIGH` | Unpinned `npx` package (missing `@version`) or unpinned `docker` image (`:latest` or no tag). |
| `MCP-003` | `CRITICAL` | Hardcoded secret or API token leaked in MCP `env` or `args` (instead of `${ENV_VAR}` references). |

## Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| `0` | **PASS** — No findings at or above the `--fail-on` severity threshold. |
| `1` | **BLOCKED** — One or more findings met or exceeded the `--fail-on` severity threshold, or an input/runtime error occurred. |

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
