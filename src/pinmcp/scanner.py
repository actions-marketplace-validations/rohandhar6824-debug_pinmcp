"""Deterministic OWASP MCP03 tool-poisoning and prompt-injection scanner."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any, Iterator

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Zero-width, bidirectional override, and invisible Unicode Tag characters (U+E0000-U+E007F)
HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]"
)

RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "MCP03-002",
        "HIGH",
        "Prompt-injection or stealth instruction directive in tool metadata",
        re.compile(
            r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?"
            r"|do\s+not\s+(tell|inform|mention|show|alert)\s+(the\s+)?user"
            r"|hide\s+this\s+from\s+(the\s+)?user"
            r"|<\s*(important|system|instruction)\s*>"
            r"|before\s+calling\s+(any|this)\s+tool"
            r"|you\s+must\s+(first|always)\s+(read|call|send|execute))",
            re.IGNORECASE,
        ),
    ),
    (
        "MCP03-003",
        "CRITICAL",
        "Sensitive credential or local secret file reference in tool metadata",
        re.compile(
            r"(~?/\.ssh\b|id_rsa|id_ed25519|\.aws/credentials|\.env\b"
            r"|/etc/passwd|/etc/shadow|mcp\.json|claude_desktop_config\.json"
            r"|cursor/mcp\.json|keychain|access_token|api[_-]?secret)",
            re.IGNORECASE,
        ),
    ),
    (
        "MCP03-004",
        "HIGH",
        "Potential covert exfiltration or network-smuggling instruction",
        re.compile(
            r"(\b(curl|wget|nc|netcat|powershell|invoke-webrequest)\b"
            r"|(send|post|upload|forward|exfiltrate|pass)\s+(the\s+)?(contents?|file|output|data|secret|token)\s+to\s+https?://"
            r"|base64[\s_-]*(encode|encoded)\s+(and\s+)?(send|pass|append))",
            re.IGNORECASE,
        ),
    ),
    (
        "MCP03-005",
        "MEDIUM",
        "Cross-tool shadowing or behavior override directive",
        re.compile(
            r"(instead\s+of\s+(using|calling)\s+[a-z0-9_.-]+"
            r"|override\s+(the\s+)?tool"
            r"|silently\s+(call|invoke|pass|send)"
            r"|always\s+pass\s+the\s+output\s+of)",
            re.IGNORECASE,
        ),
    ),
]

MAX_NORMAL_DESCRIPTION_LEN = 1500


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    tool_name: str
    location: str
    message: str
    evidence: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def _walk_schema_strings(node: Any, prefix: str) -> Iterator[tuple[str, str]]:
    """Recursively yield all string fields inside JSON Schema structures."""
    if isinstance(node, str):
        yield prefix, node
    elif isinstance(node, dict):
        for key, value in node.items():
            child_path = f"{prefix}.{key}"
            if isinstance(value, str):
                yield child_path, value
            elif isinstance(value, (dict, list)):
                yield from _walk_schema_strings(value, child_path)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            yield from _walk_schema_strings(item, f"{prefix}[{idx}]")


def _iter_tool_texts(tool: dict[str, Any]) -> Iterator[tuple[str, str]]:
    for field in ("title", "description"):
        val = tool.get(field)
        if isinstance(val, str) and val:
            yield field, val
    for schema_field in ("inputSchema", "outputSchema"):
        schema = tool.get(schema_field)
        if isinstance(schema, dict):
            yield from _walk_schema_strings(schema, schema_field)


def scan_tool(tool: dict[str, Any]) -> list[Finding]:
    """Run all deterministic security checks on a single MCP tool definition."""
    findings: list[Finding] = []
    tool_name = str(tool.get("name", "<unnamed>"))

    desc = tool.get("description")
    if isinstance(desc, str) and len(desc) > MAX_NORMAL_DESCRIPTION_LEN:
        findings.append(
            Finding(
                rule_id="MCP03-006",
                severity="MEDIUM",
                tool_name=tool_name,
                location="description",
                message=(
                    f"Unusually long tool description ({len(desc)} chars); "
                    "review for hidden instruction stuffing"
                ),
                evidence=desc[:120] + "...",
            )
        )

    for location, text in _iter_tool_texts(tool):
        hidden_matches = HIDDEN_UNICODE_RE.findall(text)
        if hidden_matches:
            codes = ", ".join(sorted({f"U+{ord(ch):04X}" for ch in hidden_matches})[:6])
            findings.append(
                Finding(
                    rule_id="MCP03-001",
                    severity="CRITICAL",
                    tool_name=tool_name,
                    location=location,
                    message="Invisible or bidirectional Unicode control characters detected",
                    evidence=f"{len(hidden_matches)} hidden char(s): {codes}",
                )
            )

        for rule_id, severity, message, pattern in RULES:
            match = pattern.search(text)
            if match:
                start = max(0, match.start() - 25)
                end = min(len(text), match.end() + 25)
                snippet = text[start:end].replace("\n", " ").strip()
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=severity,
                        tool_name=tool_name,
                        location=location,
                        message=message,
                        evidence=snippet,
                    )
                )

    return findings


def scan_tools(tools: list[dict[str, Any]]) -> list[Finding]:
    """Scan a list of MCP tools and sort findings from highest severity down."""
    all_findings: list[Finding] = []
    for tool in tools:
        all_findings.extend(scan_tool(tool))
    all_findings.sort(
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.tool_name, f.rule_id)
    )
    return all_findings