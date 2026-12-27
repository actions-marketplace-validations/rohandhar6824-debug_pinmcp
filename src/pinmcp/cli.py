"""Command-line interface for PinMCP."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from pinmcp import __version__
from pinmcp.lockfile import (
    build_server_lock_entry,
    load_lockfile,
    save_lockfile,
    verify_server_tools,
)
from pinmcp.probe import MCPProbeError, probe_stdio_server
from pinmcp.scanner import SEVERITY_RANK, scan_tools


def _clean_command(raw_cmd: list[str]) -> list[str]:
    if raw_cmd and raw_cmd[0] == "--":
        return raw_cmd[1:]
    return raw_cmd


def _load_tools_source(
    from_json: str | None,
    command: list[str],
    timeout: float,
) -> list[dict[str, Any]]:
    if from_json:
        payload = json.loads(Path(from_json).read_text(encoding="utf-8"))
        if isinstance(payload, dict) and "tools" in payload:
            return list(payload["tools"])
        if isinstance(payload, list):
            return list(payload)
        raise ValueError("JSON file must contain a list of tools or {'tools': [...]}.")
    return probe_stdio_server(command, timeout=timeout)


def _cmd_init(args: argparse.Namespace) -> int:
    cmd = _clean_command(args.command)
    tools = _load_tools_source(args.from_json, cmd, args.timeout)
    findings = scan_tools(tools)

    lock_path = Path(args.lockfile)
    lock_data = load_lockfile(lock_path)
    lock_data.setdefault("servers", {})[args.server] = build_server_lock_entry(
        tools=tools,
        command=cmd or None,
    )
    save_lockfile(lock_path, lock_data)

    print(f"[PinMCP] Pinned {len(tools)} tool(s) for '{args.server}' -> {lock_path}")
    if findings:
        print(
            f"[PinMCP] WARNING: {len(findings)} security finding(s) detected during pinning. "
            "Run 'pinmcp scan' to inspect."
        )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    lock_path = Path(args.lockfile)
    if not lock_path.exists():
        print(f"[PinMCP] ERROR: Lockfile not found: {lock_path}", file=sys.stderr)
        return 2

    lock_data = load_lockfile(lock_path)
    server_entry = lock_data.get("servers", {}).get(args.server)
    if not server_entry:
        print(
            f"[PinMCP] ERROR: Server '{args.server}' not found in {lock_path}",
            file=sys.stderr,
        )
        return 2

    cmd = _clean_command(args.command) or server_entry.get("command", [])
    live_tools = _load_tools_source(args.from_json, cmd, args.timeout)
    result = verify_server_tools(args.server, server_entry["tools"], live_tools)

    if result.passed:
        print(
            f"[PinMCP] PASS: All {result.unchanged_count} tool(s) for '{args.server}' "
            "match pinned SHA-256 hashes."
        )
        return 0

    print(f"[PinMCP] FAIL: Tool drift / rug-pull detected for '{args.server}'!")
    for name in result.added:
        print(f"  + ADDED (unpinned): {name}")
    for name in result.removed:
        print(f"  - REMOVED: {name}")
    for mut in result.mutated:
        parts = ", ".join(mut.changed_parts)
        print(
            f"  ! MUTATED: {mut.tool_name} ({parts})\n"
            f"      expected: {mut.expected_sha256[:16]}...\n"
            f"      actual:   {mut.actual_sha256[:16]}..."
        )
    return 1


def _cmd_scan(args: argparse.Namespace) -> int:
    cmd = _clean_command(args.command)
    tools = _load_tools_source(args.from_json, cmd, args.timeout)
    findings = scan_tools(tools)

    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    elif not findings:
        print(f"[PinMCP] CLEAN: 0 findings across {len(tools)} tool(s).")
    else:
        print(f"[PinMCP] Found {len(findings)} issue(s) across {len(tools)} tool(s):")
        for f in findings:
            print(
                f"  [{f.severity}] {f.rule_id} | tool={f.tool_name} ({f.location})\n"
                f"      {f.message}\n"
                f"      evidence: {f.evidence}"
            )

    threshold = SEVERITY_RANK[args.fail_on]
    should_fail = any(SEVERITY_RANK[f.severity] >= threshold for f in findings)
    return 1 if should_fail else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pinmcp",
        description="Zero-cloud cryptographic lockfile and deterministic scanner for MCP servers.",
    )
    parser.add_argument("--version", action="version", version=f"pinmcp {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    # init
    p_init = sub.add_parser("init", help="Pin an MCP server's tools into mcp.lock.json")
    p_init.add_argument("--server", required=True, help="Logical name for this MCP server")
    p_init.add_argument("--lockfile", default="mcp.lock.json", help="Path to lockfile")
    p_init.add_argument("--from-json", help="Read tools list from a JSON file instead of STDIO")
    p_init.add_argument("--timeout", type=float, default=15.0, help="STDIO probe timeout (s)")
    p_init.add_argument("command", nargs=argparse.REMAINDER, help="MCP server command after --")
    p_init.set_defaults(func=_cmd_init)

    # verify
    p_verify = sub.add_parser("verify", help="Verify live MCP server tools against mcp.lock.json")
    p_verify.add_argument("--server", required=True, help="Logical name in lockfile")
    p_verify.add_argument("--lockfile", default="mcp.lock.json", help="Path to lockfile")
    p_verify.add_argument("--from-json", help="Verify a JSON tools snapshot instead of STDIO")
    p_verify.add_argument("--timeout", type=float, default=15.0, help="STDIO probe timeout (s)")
    p_verify.add_argument("command", nargs=argparse.REMAINDER, help="Optional override command after --")
    p_verify.set_defaults(func=_cmd_verify)

    # scan
    p_scan = sub.add_parser("scan", help="Scan MCP tool metadata for OWASP MCP03 poisoning")
    p_scan.add_argument("--from-json", help="Scan a JSON tools snapshot instead of STDIO")
    p_scan.add_argument("--timeout", type=float, default=15.0, help="STDIO probe timeout (s)")
    p_scan.add_argument(
        "--fail-on",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="HIGH",
        help="Minimum severity that exits with code 1 (default: HIGH)",
    )
    p_scan.add_argument("--json", action="store_true", help="Output findings as JSON")
    p_scan.add_argument("command", nargs=argparse.REMAINDER, help="MCP server command after --")
    p_scan.set_defaults(func=_cmd_scan)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (MCPProbeError, ValueError, FileNotFoundError) as exc:
        print(f"[PinMCP] ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())