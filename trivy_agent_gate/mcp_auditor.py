"""Security auditor for Model Context Protocol (MCP) server configuration manifests."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .models import Finding

# Dangerous shells or command wrappers
_SHELL_EXECUTABLES = {"sh", "bash", "zsh", "ash", "dash", "cmd", "cmd.exe", "powershell", "pwsh"}

# Dangerous shell flags / patterns in args
_DANGEROUS_ARG_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:^|\s)rm\s+-[a-zA-Z]*r[a-zA-Z]*f|\brm\s+-rf\b", re.IGNORECASE), "Destructive 'rm -rf' command"),
    (re.compile(r"\b(?:curl|wget)\b[^|]*\|\s*(?:sh|bash)\b", re.IGNORECASE), "Remote pipe-to-shell execution"),
    (re.compile(r"\bsudo\b", re.IGNORECASE), "Privilege escalation via 'sudo'"),
    (re.compile(r"--privileged\b", re.IGNORECASE), "Privileged container flag '--privileged'"),
    (re.compile(r"/var/run/docker\.sock", re.IGNORECASE), "Host Docker socket mount"),
    (re.compile(r"\b(?:eval|exec)\s*\(", re.IGNORECASE), "Dynamic code evaluation"),
    (re.compile(r"--allow-all\b|--dangerously-skip-permissions\b", re.IGNORECASE), "Overly permissive bypass flag"),
]

# Secret detection patterns
_SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH|CREDENTIAL|BEARER)",
    re.IGNORECASE,
)

_SECRET_VALUE_RE = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|Bearer\s+[A-Za-z0-9._-]{16,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)",
)

# Check whether an npm package spec has an explicit version pin (e.g. pkg@1.2.3 or @scope/pkg@1.2.3)
_NPX_PINNED_RE = re.compile(r"^(?:@[^/\s]+/)?[^@\s]+@(?!latest$|next$|canary$)[0-9A-Za-z._-]+$")


def _is_env_reference(value: str) -> bool:
    """Return True if value is a placeholder referencing an environment variable."""
    stripped = value.strip()
    if not stripped:
        return True
    if stripped.startswith("${") and stripped.endswith("}"):
        return True
    if stripped.startswith("$") and " " not in stripped:
        return True
    if stripped.lower() in {"changeme", "your_token_here", "replace_me", "<redacted>"}:
        return True
    return False


def _extract_npx_package(args: list[str]) -> str | None:
    """Extract the target package argument from an `npx` invocation."""
    skip_next = False
    flags_with_values = {"-p", "--package", "--registry", "--cache", "--prefix"}
    for idx, arg in enumerate(args):
        if skip_next:
            skip_next = False
            # If -p/--package was used, the value itself is the package spec
            if idx > 0 and args[idx - 1] in {"-p", "--package"}:
                return arg
            continue
        if arg in flags_with_values:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def _extract_docker_image(args: list[str]) -> str | None:
    """Extract the container image name from `docker run ... <image>` arguments."""
    if not args or args[0] != "run":
        return None
    flags_with_values = {
        "-e", "--env", "-v", "--volume", "-p", "--publish", "--name",
        "--network", "--net", "-u", "--user", "-w", "--workdir",
        "--mount", "--entrypoint", "--platform", "--env-file",
    }
    skip_next = False
    for arg in args[1:]:
        if skip_next:
            skip_next = False
            continue
        if arg in flags_with_values:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def _is_docker_image_unpinned(image: str) -> bool:
    if "@sha256:" in image:
        return False
    last_part = image.rsplit("/", 1)[-1]
    if ":" not in last_part:
        return True
    return last_part.rsplit(":", 1)[-1].lower() == "latest"


def audit_mcp_config(config: dict[str, Any], source: str = "mcp_config.json") -> list[Finding]:
    """Audit an MCP server configuration dictionary for security risks."""
    if not isinstance(config, dict):
        raise ValueError("MCP configuration must be a JSON object.")

    servers = config.get("mcpServers")
    if servers is None:
        servers = config.get("servers", {})
    if not isinstance(servers, dict):
        raise ValueError("MCP configuration 'mcpServers' field must be an object.")

    findings: list[Finding] = []

    for server_name, server_cfg in servers.items():
        if not isinstance(server_cfg, dict):
            continue

        command = str(server_cfg.get("command") or "").strip()
        raw_args = server_cfg.get("args") or []
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else [str(raw_args)]
        env = server_cfg.get("env") or {}

        cmd_base = Path(command).name.lower() if command else ""

        # 1. Dangerous shell execution
        if cmd_base in _SHELL_EXECUTABLES:
            if any(flag in {"-c", "-lc", "/c", "-Command", "-EncodedCommand"} for flag in args):
                findings.append(
                    Finding(
                        rule_id="MCP-001",
                        severity="CRITICAL",
                        category="mcp",
                        source=f"{source}::{server_name}",
                        message=f"MCP server '{server_name}' invokes interactive shell '{command}' with command execution flag.",
                        remediation="Execute the target MCP binary directly without wrapping in a shell.",
                    )
                )

        joined_args = " ".join(args)
        for pattern, description in _DANGEROUS_ARG_PATTERNS:
            if pattern.search(joined_args) or pattern.search(command):
                findings.append(
                    Finding(
                        rule_id="MCP-001",
                        severity="CRITICAL",
                        category="mcp",
                        source=f"{source}::{server_name}",
                        message=f"MCP server '{server_name}' contains dangerous argument pattern: {description}.",
                        remediation="Remove dangerous shell/privilege flags and restrict MCP server permissions.",
                    )
                )

        # 2. Unpinned npx or docker images
        if cmd_base in {"npx", "npx.cmd"}:
            pkg = _extract_npx_package(args)
            if pkg and not _NPX_PINNED_RE.match(pkg):
                findings.append(
                    Finding(
                        rule_id="MCP-002",
                        severity="HIGH",
                        category="mcp",
                        source=f"{source}::{server_name}",
                        message=f"MCP server '{server_name}' runs unpinned npx package '{pkg}'.",
                        remediation="Pin the package to an exact semantic version (e.g., '@scope/pkg@1.2.3').",
                    )
                )

        if cmd_base in {"docker", "docker.exe", "podman"}:
            image = _extract_docker_image(args)
            if image and _is_docker_image_unpinned(image):
                findings.append(
                    Finding(
                        rule_id="MCP-002",
                        severity="HIGH",
                        category="mcp",
                        source=f"{source}::{server_name}",
                        message=f"MCP server '{server_name}' runs unpinned container image '{image}'.",
                        remediation="Pin the container image to an immutable version tag or @sha256 digest.",
                    )
                )

        # 3. Hardcoded secrets in env or args
        if isinstance(env, dict):
            for key, value in env.items():
                val_str = str(value)
                if _SECRET_VALUE_RE.search(val_str):
                    findings.append(
                        Finding(
                            rule_id="MCP-003",
                            severity="CRITICAL",
                            category="mcp",
                            source=f"{source}::{server_name}",
                            message=f"Hardcoded secret token leaked in MCP env variable '{key}'.",
                            remediation="Reference secrets via environment indirection (e.g., '${MY_TOKEN}') or a secret store.",
                        )
                    )
                elif _SENSITIVE_ENV_KEY_RE.search(str(key)) and not _is_env_reference(val_str):
                    findings.append(
                        Finding(
                            rule_id="MCP-003",
                            severity="CRITICAL",
                            category="mcp",
                            source=f"{source}::{server_name}",
                            message=f"Plaintext credential assigned to sensitive MCP env key '{key}'.",
                            remediation="Use an environment variable placeholder like '${" + str(key) + "}' instead of a literal secret.",
                        )
                    )

        for arg in args:
            if _SECRET_VALUE_RE.search(arg):
                findings.append(
                    Finding(
                        rule_id="MCP-003",
                        severity="CRITICAL",
                        category="mcp",
                        source=f"{source}::{server_name}",
                        message=f"Hardcoded secret token leaked in MCP command arguments for '{server_name}'.",
                        remediation="Never pass plaintext tokens in CLI arguments; use runtime environment injection.",
                    )
                )

    return findings


def audit_mcp_file(path: str | Path) -> list[Finding]:
    """Load and audit an MCP server JSON manifest file from disk."""
    file_path = Path(path)
    data = json.loads(file_path.read_text(encoding="utf-8"))
    return audit_mcp_config(data, source=str(file_path))
