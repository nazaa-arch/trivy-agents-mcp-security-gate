# Changelog

All notable changes to `trivy-agents-mcp-security-gate` will be documented in this file.

## [1.0.0] - 2026-12-27 (`update`)

### Stable Release
- Promoted to stable `v1.0.0` release.

## [0.1.0] - 2026-12-19

### Added
- Zero-dependency Python 3.10+ CLI (`trivy-agent-gate` / `python -m trivy_agent_gate`).
- `dockerfile_scanner.py`: Static policy checks for Dockerfiles and `docker-compose` files (`:latest` / unpinned base images, root `USER`, `curl | sh` / `wget | bash` remote execution, hardcoded secrets, `privileged: true`, and Docker socket mounts).
- `trivy_parser.py`: Trivy JSON vulnerability, misconfiguration, and secret report parser with configurable severity thresholds and an optional `trivy` subprocess wrapper.
- `mcp_auditor.py`: MCP server manifest (`mcpServers`) auditor detecting dangerous shell arguments, unpinned `npx`/`docker` invocations, and hardcoded secrets in `env` or `args`.
- `cli.py`: Unified `gate` command plus targeted `dockerfile`, `trivy`, and `mcp` subcommands with text/JSON output and deterministic exit codes (`0` pass, `1` blocked).
- Example fixtures (`examples/Dockerfile.unsafe`, `examples/trivy_report.json`, `examples/mcp_config.json`) and full `unittest` test suite.
