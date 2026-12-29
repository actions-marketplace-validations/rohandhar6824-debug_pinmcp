"""Lockfile generation, storage, and rug-pull drift verification."""

from __future__ import annotations

import difflib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pinmcp.canon import fingerprint_tool, normalize_tool

LOCKFILE_VERSION = 1
MAX_DIFF_LINES = 30


@dataclass
class MutationDetail:
    tool_name: str
    changed_parts: list[str]
    expected_sha256: str
    actual_sha256: str
    diff_lines: list[str] = field(default_factory=list)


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


def _unified_lines(
    old_lines: list[str],
    new_lines: list[str],
    label: str,
    context_lines: int = 1,
) -> list[str]:
    return list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"pinned:{label}",
            tofile=f"live:{label}",
            n=context_lines,
            lineterm="",
        )
    )


def _format_json_lines(obj: Any) -> list[str]:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False).splitlines()


def _build_tool_diff(
    expected_snapshot: dict[str, Any],
    live_tool: dict[str, Any],
    changed_parts: list[str],
    max_lines: int = MAX_DIFF_LINES,
) -> list[str]:
    lines: list[str] = []

    if "description/title" in changed_parts:
        old_title = str(expected_snapshot.get("title", ""))
        new_title = str(live_tool.get("title", ""))
        if old_title != new_title:
            lines.extend(
                _unified_lines(old_title.splitlines(), new_title.splitlines(), "title")
            )

        old_desc = str(expected_snapshot.get("description", ""))
        new_desc = str(live_tool.get("description", ""))
        if old_desc != new_desc:
            lines.extend(
                _unified_lines(
                    old_desc.splitlines(), new_desc.splitlines(), "description"
                )
            )

    if "input/output schema" in changed_parts:
        for schema_key in ("inputSchema", "outputSchema"):
            old_schema = expected_snapshot.get(schema_key, {})
            new_schema = live_tool.get(schema_key, {})
            if old_schema != new_schema:
                lines.extend(
                    _unified_lines(
                        _format_json_lines(old_schema),
                        _format_json_lines(new_schema),
                        schema_key,
                    )
                )

    if "annotations" in changed_parts:
        old_ann = expected_snapshot.get("annotations", {})
        new_ann = live_tool.get("annotations", {})
        if old_ann != new_ann:
            lines.extend(
                _unified_lines(
                    _format_json_lines(old_ann),
                    _format_json_lines(new_ann),
                    "annotations",
                )
            )

    if not lines:
        lines.extend(
            _unified_lines(
                _format_json_lines(normalize_tool(expected_snapshot)),
                _format_json_lines(normalize_tool(live_tool)),
                "tool",
            )
        )

    if len(lines) > max_lines:
        omitted = len(lines) - max_lines
        lines = lines[:max_lines] + [f"... (diff truncated; {omitted} more line(s))"]

    return lines


def build_server_lock_entry(
    tools: list[dict[str, Any]],
    command: list[str] | None = None,
) -> dict[str, Any]:
    pinned_tools: dict[str, dict[str, Any]] = {}
    for tool in sorted(tools, key=lambda t: str(t.get("name", ""))):
        name = tool.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("Every MCP tool must have a non-empty string 'name'.")
        tool_entry: dict[str, Any] = dict(fingerprint_tool(tool))
        tool_entry["snapshot"] = normalize_tool(tool)
        pinned_tools[name] = tool_entry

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
    locked_tools: dict[str, dict[str, Any]],
    live_tools: list[dict[str, Any]],
) -> VerificationResult:
    live_map: dict[str, dict[str, str]] = {}
    live_tool_map: dict[str, dict[str, Any]] = {}
    for tool in live_tools:
        name = str(tool.get("name", ""))
        live_map[name] = fingerprint_tool(tool)
        live_tool_map[name] = tool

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

        diff_lines: list[str] = []
        expected_snapshot = expected.get("snapshot")
        if isinstance(expected_snapshot, dict):
            diff_lines = _build_tool_diff(
                expected_snapshot=expected_snapshot,
                live_tool=live_tool_map[name],
                changed_parts=changed_parts,
            )

        result.mutated.append(
            MutationDetail(
                tool_name=name,
                changed_parts=changed_parts,
                expected_sha256=expected["sha256"],
                actual_sha256=actual["sha256"],
                diff_lines=diff_lines,
            )
        )

    return result