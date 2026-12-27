"""SARIF 2.1.0 report generator for GitHub Code Scanning integration (Team+ tier)."""

from __future__ import annotations

import hashlib
from typing import Any

from pinmcp import __version__
from pinmcp.scanner import Finding

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_INFO_URI = "https://github.com/rohandhar6824-debug/pinmcp"

SEVERITY_TO_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

SEVERITY_TO_SECURITY_SCORE = {
    "CRITICAL": "9.5",
    "HIGH": "7.8",
    "MEDIUM": "5.5",
    "LOW": "2.5",
}


def findings_to_sarif(
    findings: list[Finding],
    artifact_uri: str = "mcp.lock.json",
) -> dict[str, Any]:
    """Convert PinMCP scanner findings into a GitHub-compatible SARIF 2.1.0 payload."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        level = SEVERITY_TO_SARIF_LEVEL.get(finding.severity, "warning")
        sec_score = SEVERITY_TO_SECURITY_SCORE.get(finding.severity, "5.0")

        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.rule_id.replace("-", "_"),
                "shortDescription": {"text": finding.message},
                "fullDescription": {
                    "text": (
                        f"OWASP MCP03 deterministic check ({finding.rule_id}): "
                        f"{finding.message}"
                    )
                },
                "helpUri": TOOL_INFO_URI,
                "defaultConfiguration": {"level": level},
                "properties": {
                    "precision": "very-high",
                    "security-severity": sec_score,
                    "tags": ["security", "owasp-mcp03", "mcp", "ai-agents"],
                },
            }

        fp_seed = f"{finding.rule_id}:{finding.tool_name}:{finding.location}"
        fingerprint = hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:32]

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": level,
                "message": {
                    "text": (
                        f"[{finding.severity}] MCP tool '{finding.tool_name}' "
                        f"({finding.location}): {finding.message}. "
                        f"Evidence: {finding.evidence}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1, "startColumn": 1},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": fingerprint,
                },
                "properties": {
                    "tool_name": finding.tool_name,
                    "metadata_location": finding.location,
                    "severity": finding.severity,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PinMCP",
                        "version": __version__,
                        "informationUri": TOOL_INFO_URI,
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": results,
            }
        ],
    }