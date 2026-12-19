"""Static security scanner for Dockerfiles and docker-compose manifests."""

from __future__ import annotations

import re
from pathlib import Path

from .models import Finding

# Matches `FROM [--platform=...] <image> [AS stage]`
_FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(?P<image>\S+)(?:\s+AS\s+\S+)?\s*$",
    re.IGNORECASE,
)

# Matches `USER <user>[:<group>]`
_USER_RE = re.compile(r"^\s*USER\s+(?P<user>\S+)", re.IGNORECASE)

# Matches `curl ... | sh` or `wget ... | bash` etc.
_PIPE_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:/usr/bin/|/bin/)?(?:sh|bash|ash|dash|zsh)\b",
    re.IGNORECASE,
)

# Matches ENV / ARG assignments
_ENV_ARG_RE = re.compile(r"^\s*(?:ENV|ARG)\s+(?P<body>.+)$", re.IGNORECASE)

# Sensitive key names
_SECRET_KEY_RE = re.compile(
    r"(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH[_-]?TOKEN|CLIENT[_-]?SECRET)",
    re.IGNORECASE,
)

# Known high-confidence secret value prefixes
_SECRET_VALUE_RE = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)",
)

# Compose patterns (line-based, stdlib-only YAML subset)
_COMPOSE_IMAGE_RE = re.compile(r"^\s*image\s*:\s*['\"]?(?P<image>[^'\"#\s]+)['\"]?", re.IGNORECASE)
_COMPOSE_PRIVILEGED_RE = re.compile(r"^\s*privileged\s*:\s*true\b", re.IGNORECASE)
_COMPOSE_DOCKER_SOCK_RE = re.compile(r"/var/run/docker\.sock", re.IGNORECASE)
_COMPOSE_ENV_KV_RE = re.compile(
    r"^\s*(?:-\s*)?(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(?P<val>.+?)\s*$"
)


def _is_placeholder(value: str) -> bool:
    """Return True if value looks like an env interpolation or empty placeholder."""
    cleaned = value.strip().strip("'\"")
    if not cleaned:
        return True
    if cleaned.startswith("${") and cleaned.endswith("}"):
        return True
    if cleaned.startswith("$") and not any(ch.isspace() for ch in cleaned):
        return True
    lowered = cleaned.lower()
    if lowered in {"changeme", "replace_me", "your_api_key", "none", "null", "true", "false"}:
        return True
    return False


def _is_image_unpinned(image: str) -> tuple[bool, str]:
    """Check whether a container image reference uses :latest or omits a version/digest."""
    cleaned = image.strip().strip("'\"")
    if cleaned.lower() == "scratch":
        return False, ""
    if cleaned.startswith("$"):
        return False, ""
    if "@sha256:" in cleaned:
        return False, ""

    # Separate registry port (e.g. localhost:5000/repo) from image tag
    last_segment = cleaned.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return True, f"Image '{cleaned}' has no explicit tag or sha256 digest."
    tag = last_segment.rsplit(":", 1)[-1].lower()
    if tag == "latest":
        return True, f"Image '{cleaned}' uses mutable ':latest' tag."
    return False, ""


def _check_secret_assignment(
    key: str,
    value: str,
    source: str,
    line_no: int,
    category: str,
) -> Finding | None:
    cleaned_val = value.strip().strip("'\"")
    if _SECRET_VALUE_RE.search(cleaned_val):
        return Finding(
            rule_id="DOCKER-004",
            severity="CRITICAL",
            category=category,
            source=source,
            line=line_no,
            message=f"Hardcoded secret token detected in '{key}'.",
            remediation="Inject secrets at runtime via secret managers or environment references instead of hardcoding.",
        )
    if _SECRET_KEY_RE.search(key) and not _is_placeholder(cleaned_val):
        return Finding(
            rule_id="DOCKER-004",
            severity="CRITICAL",
            category=category,
            source=source,
            line=line_no,
            message=f"Potential hardcoded secret assigned to sensitive variable '{key}'.",
            remediation="Pass sensitive credentials at runtime rather than baking them into container definitions.",
        )
    return None


def scan_dockerfile_content(content: str, source: str = "Dockerfile") -> list[Finding]:
    """Scan Dockerfile text and return policy findings."""
    findings: list[Finding] = []
    lines = content.splitlines()
    last_user: tuple[str, int] | None = None
    has_from = False

    # Join line continuations while tracking starting line number
    logical_lines: list[tuple[int, str]] = []
    buf = ""
    start_line = 1
    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = idx
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            logical_lines.append((start_line, buf.strip()))
            buf = ""
    if buf:
        logical_lines.append((start_line, buf.strip()))

    for line_no, stmt in logical_lines:
        # 1. Check FROM image pinning
        from_match = _FROM_RE.match(stmt)
        if from_match:
            has_from = True
            image = from_match.group("image")
            unpinned, reason = _is_image_unpinned(image)
            if unpinned:
                findings.append(
                    Finding(
                        rule_id="DOCKER-001",
                        severity="HIGH",
                        category="dockerfile",
                        source=source,
                        line=line_no,
                        message=reason,
                        remediation="Pin base images to an immutable version tag or @sha256 digest.",
                    )
                )
            continue

        # 2. Track USER directives
        user_match = _USER_RE.match(stmt)
        if user_match:
            user_val = user_match.group("user").split(":", 1)[0].strip().lower()
            last_user = (user_val, line_no)
            if user_val in {"root", "0"}:
                findings.append(
                    Finding(
                        rule_id="DOCKER-002",
                        severity="HIGH",
                        category="dockerfile",
                        source=source,
                        line=line_no,
                        message=f"Container explicitly switches to root user ('{user_match.group('user')}').",
                        remediation="Create and switch to a dedicated non-root USER before ENTRYPOINT/CMD.",
                    )
                )
            continue

        # 3. Check curl/wget | sh
        if _PIPE_SHELL_RE.search(stmt):
            findings.append(
                Finding(
                    rule_id="DOCKER-003",
                    severity="CRITICAL",
                    category="dockerfile",
                    source=source,
                    line=line_no,
                    message="Remote script piped directly into a shell (curl/wget | sh).",
                    remediation="Download artifacts, verify checksums/signatures, and execute explicitly.",
                )
            )

        # 4. Check privileged: true if someone scans a compose snippet or inline label
        if _COMPOSE_PRIVILEGED_RE.search(stmt):
            findings.append(
                Finding(
                    rule_id="DOCKER-005",
                    severity="CRITICAL",
                    category="dockerfile",
                    source=source,
                    line=line_no,
                    message="Privileged mode ('privileged: true') is disallowed.",
                    remediation="Remove 'privileged: true' and grant only minimal Linux capabilities.",
                )
            )

        # 5. Check hardcoded secrets in ENV / ARG
        env_match = _ENV_ARG_RE.match(stmt)
        if env_match:
            body = env_match.group("body").strip()
            pairs: list[tuple[str, str]] = []
            if "=" in body:
                for token in re.findall(r'([A-Za-z_][A-Za-z0-9_]*)=(".*?"|\'.*?\'|\S+)', body):
                    pairs.append((token[0], token[1]))
            else:
                parts = body.split(None, 1)
                if len(parts) == 2:
                    pairs.append((parts[0], parts[1]))
            for key, val in pairs:
                secret_finding = _check_secret_assignment(
                    key, val, source, line_no, category="dockerfile"
                )
                if secret_finding:
                    findings.append(secret_finding)
        elif _SECRET_VALUE_RE.search(stmt):
            findings.append(
                Finding(
                    rule_id="DOCKER-004",
                    severity="CRITICAL",
                    category="dockerfile",
                    source=source,
                    line=line_no,
                    message="Hardcoded secret token detected in Dockerfile instruction.",
                    remediation="Remove hardcoded credentials and use build secrets or runtime env vars.",
                )
            )

    # Missing USER directive defaults to root
    if has_from and last_user is None:
        findings.append(
            Finding(
                rule_id="DOCKER-002",
                severity="HIGH",
                category="dockerfile",
                source=source,
                message="No USER directive found; container will run as root by default.",
                remediation="Add a non-root USER instruction (e.g., `USER 10001:10001`).",
            )
        )

    return findings


def scan_compose_content(content: str, source: str = "docker-compose.yml") -> list[Finding]:
    """Scan docker-compose YAML text (stdlib-only) and return policy findings."""
    findings: list[Finding] = []
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # 1. privileged: true
        if _COMPOSE_PRIVILEGED_RE.match(raw_line):
            findings.append(
                Finding(
                    rule_id="DOCKER-005",
                    severity="CRITICAL",
                    category="compose",
                    source=source,
                    line=line_no,
                    message="Compose service enables 'privileged: true', granting full host access.",
                    remediation="Remove 'privileged: true' and use least-privilege capabilities.",
                )
            )
            continue

        # 2. Docker socket mount
        if _COMPOSE_DOCKER_SOCK_RE.search(raw_line):
            findings.append(
                Finding(
                    rule_id="DOCKER-006",
                    severity="HIGH",
                    category="compose",
                    source=source,
                    line=line_no,
                    message="Host Docker socket (/var/run/docker.sock) is mounted into the container.",
                    remediation="Avoid mounting the host Docker socket into agent-accessible containers.",
                )
            )

        # 3. Unpinned image
        img_match = _COMPOSE_IMAGE_RE.match(raw_line)
        if img_match:
            unpinned, reason = _is_image_unpinned(img_match.group("image"))
            if unpinned:
                findings.append(
                    Finding(
                        rule_id="DOCKER-001",
                        severity="HIGH",
                        category="compose",
                        source=source,
                        line=line_no,
                        message=reason,
                        remediation="Pin service images to a specific version tag or @sha256 digest.",
                    )
                )
            continue

        # 4. curl | sh in compose command/entrypoint
        if _PIPE_SHELL_RE.search(raw_line):
            findings.append(
                Finding(
                    rule_id="DOCKER-003",
                    severity="CRITICAL",
                    category="compose",
                    source=source,
                    line=line_no,
                    message="Remote script piped directly into a shell in compose manifest.",
                    remediation="Bake verified scripts into the image instead of piping remote scripts.",
                )
            )

        # 5. Hardcoded secrets in environment entries
        kv_match = _COMPOSE_ENV_KV_RE.match(raw_line)
        if kv_match:
            key = kv_match.group("key")
            val = kv_match.group("val")
            if key.lower() not in {"image", "build", "container_name", "command", "entrypoint", "restart"}:
                secret_finding = _check_secret_assignment(
                    key, val, source, line_no, category="compose"
                )
                if secret_finding:
                    findings.append(secret_finding)

    return findings


def scan_dockerfile_file(path: str | Path) -> list[Finding]:
    """Read and scan a Dockerfile or docker-compose file from disk."""
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8")
    name_lower = file_path.name.lower()
    if name_lower.endswith((".yml", ".yaml")) or "compose" in name_lower:
        return scan_compose_content(content, source=str(file_path))
    return scan_dockerfile_content(content, source=str(file_path))


def scan_compose_file(path: str | Path) -> list[Finding]:
    """Read and scan a docker-compose YAML file from disk."""
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8")
    return scan_compose_content(content, source=str(file_path))
