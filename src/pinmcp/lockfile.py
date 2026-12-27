"""Lockfile generation, storage, and rug-pull drift verification."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pinmcp.canon import fingerprint_tool

LOCKFILE_VERSION = 1


@dataclass
class MutationDetail:
    tool_name: str
    changed_parts: list[str]
    expected_sha256: str
    actual_sha256: str


@dataclass
class VerificationResult:
    server_name: str
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    mutated: list[MutationDetail] = field(default_factory=list)
    unchanged_count: int = 0

    @property
    def passed(self) -> bool:
        return not (self.added or self.removed or self.mutated)


def load_lockfile(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"lockfile_version": LOCKFILE_VERSION, "servers": {}}
    return json.loads(path.read_text(encoding="utf-8"))


def save_lockfile(path: Path, data: dict[str, Any]) -> None:
    data["lockfile_version"] = LOCKFILE_VERSION
    data["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def build_server_lock_entry(
    tools: list[dict[str, Any]],
    command: list[str] | None = None,
) -> dict[str, Any]:
    pinned_tools: dict[str, dict[str, str]] = {}
    for tool in sorted(tools, key=lambda t: str(t.get("name", ""))):
        name = tool.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("Every MCP tool must have a non-empty string 'name'.")
        pinned_tools[name] = fingerprint_tool(tool)

    entry: dict[str, Any] = {
        "pinned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool_count": len(pinned_tools),
        "tools": pinned_tools,
    }
    if command:
        entry["command"] = command
    return entry


def verify_server_tools(
    server_name: str,
    locked_tools: dict[str, dict[str, str]],
    live_tools: list[dict[str, Any]],
) -> VerificationResult:
    live_map: dict[str, dict[str, str]] = {}
    for tool in live_tools:
        name = str(tool.get("name", ""))
        live_map[name] = fingerprint_tool(tool)

    locked_names = set(locked_tools.keys())
    live_names = set(live_map.keys())

    result = VerificationResult(
        server_name=server_name,
        added=sorted(live_names - locked_names),
        removed=sorted(locked_names - live_names),
    )

    for name in sorted(locked_names & live_names):
        expected = locked_tools[name]
        actual = live_map[name]
        if expected["sha256"] == actual["sha256"]:
            result.unchanged_count += 1
            continue

        changed_parts: list[str] = []
        if expected.get("description_sha256") != actual["description_sha256"]:
            changed_parts.append("description/title")
        if expected.get("schema_sha256") != actual["schema_sha256"]:
            changed_parts.append("input/output schema")
        if expected.get("annotations_sha256") != actual["annotations_sha256"]:
            changed_parts.append("annotations")
        if not changed_parts:
            changed_parts.append("metadata")

        result.mutated.append(
            MutationDetail(
                tool_name=name,
                changed_parts=changed_parts,
                expected_sha256=expected["sha256"],
                actual_sha256=actual["sha256"],
            )
        )

    return result