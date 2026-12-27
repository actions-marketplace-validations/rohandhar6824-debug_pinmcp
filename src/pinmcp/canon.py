"""Canonical JSON serialization and SHA-256 fingerprinting for MCP tools."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json(obj: Any) -> str:
    """Serialize any JSON-compatible object deterministically."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_canonical(obj: Any) -> str:
    """Compute hex SHA-256 digest of the canonical JSON representation."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def normalize_tool(tool: dict[str, Any]) -> dict[str, Any]:
    """Keep all tool fields in a deterministic representation for hashing."""
    return {k: tool[k] for k in sorted(tool.keys())}


def fingerprint_tool(tool: dict[str, Any]) -> dict[str, str]:
    """Return full and component-level SHA-256 hashes for an MCP tool."""
    normalized = normalize_tool(tool)
    return {
        "sha256": sha256_canonical(normalized),
        "description_sha256": sha256_canonical(
            {
                "title": tool.get("title", ""),
                "description": tool.get("description", ""),
            }
        ),
        "schema_sha256": sha256_canonical(
            {
                "inputSchema": tool.get("inputSchema", {}),
                "outputSchema": tool.get("outputSchema", {}),
            }
        ),
        "annotations_sha256": sha256_canonical(tool.get("annotations", {})),
    }