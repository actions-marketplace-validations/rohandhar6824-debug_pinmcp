"""Deterministic runtime firewall policy engine for MCP tools/call arguments."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

SENSITIVE_PATH_RE = re.compile(
    r"(~?/\.ssh\b|id_rsa|id_ed25519|\.aws[/\\]credentials|\.env(\.[a-z0-9_-]+)?\b"
    r"|/etc/passwd|/etc/shadow|claude_desktop_config\.json|cursor[/\\]mcp\.json"
    r"|\\\.ssh\\|AppData\\Roaming\\Claude|\.\.[/\\]\.\.[/\\])",
    re.IGNORECASE,
)

SHELL_EXFIL_RE = re.compile(
    r"(\b(curl|wget|nc|ncat|netcat|Invoke-WebRequest|iwr)\b"
    r"|\bpowershell(\.exe)?\s+.*-(enc|encodedcommand)\b"
    r"|\brm\s+-[a-z]*r[a-z]*f\b"
    r"|\|\s*(sh|bash|zsh|cmd|powershell)\b"
    r"|`[^`]+`|\$\([^)]+\))",
    re.IGNORECASE,
)

URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)


@dataclass
class FirewallPolicy:
    allowed_tools: list[str] | None = None
    blocked_tools: list[str] = field(default_factory=list)
    block_sensitive_paths: bool = True
    block_shell_injection: bool = True
    blocked_path_patterns: list[str] = field(default_factory=list)
    blocked_arg_patterns: list[str] = field(default_factory=list)
    allowed_domains: list[str] | None = None
    blocked_domains: list[str] = field(default_factory=list)
    max_arg_bytes: int = 131_072  # 128 KB


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    rule_id: str | None = None
    reason: str | None = None


def default_policy_template() -> dict[str, Any]:
    return {
        "allowed_tools": None,
        "blocked_tools": [],
        "block_sensitive_paths": True,
        "block_shell_injection": True,
        "blocked_path_patterns": [],
        "blocked_arg_patterns": [],
        "allowed_domains": None,
        "blocked_domains": [],
        "max_arg_bytes": 131072,
    }


def load_policy(path: Path | None) -> FirewallPolicy:
    if path is None:
        return FirewallPolicy()
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Policy file must be a JSON object.")
    return FirewallPolicy(
        allowed_tools=raw.get("allowed_tools"),
        blocked_tools=list(raw.get("blocked_tools", [])),
        block_sensitive_paths=bool(raw.get("block_sensitive_paths", True)),
        block_shell_injection=bool(raw.get("block_shell_injection", True)),
        blocked_path_patterns=list(raw.get("blocked_path_patterns", [])),
        blocked_arg_patterns=list(raw.get("blocked_arg_patterns", [])),
        allowed_domains=raw.get("allowed_domains"),
        blocked_domains=list(raw.get("blocked_domains", [])),
        max_arg_bytes=int(raw.get("max_arg_bytes", 131_072)),
    )


def _iter_arg_strings(node: Any, path: str = "arguments") -> Iterator[tuple[str, str]]:
    if isinstance(node, str):
        yield path, node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from _iter_arg_strings(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, item in enumerate(node):
            yield from _iter_arg_strings(item, f"{path}[{i}]")


def _domain_matches(host: str, rule_domain: str) -> bool:
    h = host.lower().strip(".")
    d = rule_domain.lower().strip(".")
    return h == d or h.endswith("." + d)


def evaluate_tool_call(
    policy: FirewallPolicy,
    tool_name: str,
    arguments: Any,
) -> PolicyDecision:
    """Deterministically evaluate whether an MCP tools/call request is permitted."""
    if tool_name in policy.blocked_tools:
        return PolicyDecision(
            allowed=False,
            rule_id="FW-001",
            reason=f"Tool '{tool_name}' is explicitly blocked by policy.",
        )

    if policy.allowed_tools is not None and tool_name not in policy.allowed_tools:
        return PolicyDecision(
            allowed=False,
            rule_id="FW-002",
            reason=f"Tool '{tool_name}' is not in policy allowed_tools.",
        )

    serialized = json.dumps(arguments if arguments is not None else {}, ensure_ascii=False)
    if len(serialized.encode("utf-8")) > policy.max_arg_bytes:
        return PolicyDecision(
            allowed=False,
            rule_id="FW-003",
            reason=f"Tool arguments exceed max_arg_bytes ({policy.max_arg_bytes}).",
        )

    custom_path_res = [re.compile(p, re.IGNORECASE) for p in policy.blocked_path_patterns]
    custom_arg_res = [re.compile(p, re.IGNORECASE) for p in policy.blocked_arg_patterns]

    for arg_path, text in _iter_arg_strings(arguments):
        if policy.block_sensitive_paths and SENSITIVE_PATH_RE.search(text):
            return PolicyDecision(
                allowed=False,
                rule_id="FW-004",
                reason=f"Sensitive credential/system path blocked in {arg_path}.",
            )

        for pat in custom_path_res:
            if pat.search(text):
                return PolicyDecision(
                    allowed=False,
                    rule_id="FW-005",
                    reason=f"Custom blocked path pattern matched in {arg_path}.",
                )

        if policy.block_shell_injection and SHELL_EXFIL_RE.search(text):
            return PolicyDecision(
                allowed=False,
                rule_id="FW-006",
                reason=f"Potential shell injection or exfiltration command blocked in {arg_path}.",
            )

        for pat in custom_arg_res:
            if pat.search(text):
                return PolicyDecision(
                    allowed=False,
                    rule_id="FW-007",
                    reason=f"Custom blocked argument pattern matched in {arg_path}.",
                )

        for url_match in URL_RE.findall(text):
            parsed = urlparse(url_match)
            host = (parsed.hostname or "").lower()
            if not host:
                continue
            if any(_domain_matches(host, d) for d in policy.blocked_domains):
                return PolicyDecision(
                    allowed=False,
                    rule_id="FW-008",
                    reason=f"Outbound domain '{host}' is blocked by policy ({arg_path}).",
                )
            if policy.allowed_domains is not None and not any(
                _domain_matches(host, d) for d in policy.allowed_domains
            ):
                return PolicyDecision(
                    allowed=False,
                    rule_id="FW-009",
                    reason=f"Outbound domain '{host}' is not in allowed_domains ({arg_path}).",
                )

    return PolicyDecision(allowed=True)