"""Command-line interface for PinMCP."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from pinmcp import __version__
from pinmcp.audit import AuditLogger, export_audit_db, verify_audit_db
from pinmcp.license import (
    LicenseError,
    clear_license_cache,
    require_tier,
    resolve_license,
)
from pinmcp.lockfile import (
    build_server_lock_entry,
    load_lockfile,
    save_lockfile,
    verify_server_tools,
)
from pinmcp.policy import default_policy_template, load_policy
from pinmcp.probe import MCPProbeError, probe_stdio_server
from pinmcp.proxy import ProxyConfig, run_stdio_proxy
from pinmcp.sarif import findings_to_sarif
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
        if mut.diff_lines:
            print("      diff:")
            for line in mut.diff_lines:
                print(f"        {line}")
        else:
            print(
                "      diff: (unavailable for legacy lockfile; "
                "re-run 'pinmcp init' to store snapshots)"
            )
    return 1


def _cmd_scan(args: argparse.Namespace) -> int:
    if args.sarif:
        require_tier("team", "SARIF 2.1.0 compliance export")

    cmd = _clean_command(args.command)
    tools = _load_tools_source(args.from_json, cmd, args.timeout)
    findings = scan_tools(tools)

    if args.sarif:
        sarif_payload = findings_to_sarif(findings, artifact_uri=args.artifact_uri)
        sarif_path = Path(args.sarif)
        sarif_path.write_text(json.dumps(sarif_payload, indent=2) + "\n", encoding="utf-8")
        print(f"[PinMCP] Wrote SARIF 2.1.0 report ({len(findings)} finding(s)) -> {sarif_path}")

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


def _cmd_policy_init(args: argparse.Namespace) -> int:
    out_path = Path(args.output)
    if out_path.exists() and not args.force:
        print(
            f"[PinMCP] ERROR: {out_path} already exists (use --force to overwrite).",
            file=sys.stderr,
        )
        return 2
    out_path.write_text(
        json.dumps(default_policy_template(), indent=2) + "\n", encoding="utf-8"
    )
    print(f"[PinMCP] Wrote starter firewall policy -> {out_path}")
    return 0


def _cmd_wrap(args: argparse.Namespace) -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            reconf(encoding="utf-8", errors="replace")

    audit_logger: AuditLogger | None = None
    if args.audit_db:
        require_tier("company", "Tamper-evident SQLite audit logging")
        audit_logger = AuditLogger(Path(args.audit_db))

    locked_tools: dict[str, dict[str, Any]] | None = None
    cmd = _clean_command(args.command)

    if not args.no_lockfile:
        lock_path = Path(args.lockfile)
        if not lock_path.exists():
            print(
                f"[PinMCP] ERROR: Lockfile not found: {lock_path} "
                "(run 'pinmcp init' first or pass --no-lockfile).",
                file=sys.stderr,
            )
            return 2
        lock_data = load_lockfile(lock_path)
        server_entry = lock_data.get("servers", {}).get(args.server)
        if not server_entry:
            print(
                f"[PinMCP] ERROR: Server '{args.server}' not found in {lock_path}.",
                file=sys.stderr,
            )
            return 2
        locked_tools = server_entry["tools"]
        if not cmd:
            cmd = list(server_entry.get("command", []))

    policy = load_policy(Path(args.policy) if args.policy else None)
    cfg = ProxyConfig(
        server_name=args.server,
        command=cmd,
        locked_tools=locked_tools,
        policy=policy,
        mode=args.mode,
        scan_on_list=not args.no_scan,
        block_severity=args.block_severity,
        audit_logger=audit_logger,
    )
    return run_stdio_proxy(cfg)


def _cmd_license_activate(args: argparse.Namespace) -> int:
    record = resolve_license(key=args.key, force_online=True)
    print(
        f"[PinMCP] License activated: plan={record.tier.upper()} "
        f"key={record.display_key} status={record.status}"
    )
    return 0


def _cmd_license_status(args: argparse.Namespace) -> int:
    record = resolve_license(force_online=args.online)
    print(
        f"[PinMCP] Plan: {record.tier.upper()} | Status: {record.status} "
        f"| Key: {record.display_key} | Validated: {record.validated_at}"
    )
    return 0


def _cmd_license_clear(_args: argparse.Namespace) -> int:
    removed = clear_license_cache()
    if removed:
        print("[PinMCP] Cleared cached license.")
    else:
        print("[PinMCP] No cached license found.")
    return 0


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    require_tier("company", "Audit ledger verification")
    ok, _count, message = verify_audit_db(Path(args.db))
    prefix = "[PinMCP] PASS:" if ok else "[PinMCP] FAIL:"
    print(f"{prefix} {message}")
    return 0 if ok else 1


def _cmd_audit_export(args: argparse.Namespace) -> int:
    require_tier("company", "Audit ledger compliance export")
    content = export_audit_db(Path(args.db), fmt=args.format)
    if args.out:
        out_path = Path(args.out)
        out_path.write_text(content, encoding="utf-8")
        print(f"[PinMCP] Exported {args.format.upper()} audit log -> {out_path}")
    else:
        sys.stdout.write(content)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pinmcp",
        description="Zero-cloud cryptographic lockfile and deterministic firewall for MCP servers.",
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
    p_scan.add_argument(
        "--sarif",
        help="[Team+] Write GitHub Code Scanning SARIF 2.1.0 report to file",
    )
    p_scan.add_argument(
        "--artifact-uri",
        default="mcp.lock.json",
        help="Artifact URI referenced in SARIF locations (default: mcp.lock.json)",
    )
    p_scan.add_argument("command", nargs=argparse.REMAINDER, help="MCP server command after --")
    p_scan.set_defaults(func=_cmd_scan)

    # policy-init
    p_pol = sub.add_parser("policy-init", help="Create a starter pinmcp.policy.json file")
    p_pol.add_argument("--output", default="pinmcp.policy.json", help="Output policy path")
    p_pol.add_argument("--force", action="store_true", help="Overwrite if file exists")
    p_pol.set_defaults(func=_cmd_policy_init)

    # wrap
    p_wrap = sub.add_parser(
        "wrap",
        help="Run a real-time local STDIO firewall proxy around an MCP server",
    )
    p_wrap.add_argument("--server", required=True, help="Logical server name in mcp.lock.json")
    p_wrap.add_argument("--lockfile", default="mcp.lock.json", help="Path to lockfile")
    p_wrap.add_argument(
        "--no-lockfile",
        action="store_true",
        help="Run policy + live MCP03 scan without SHA-256 lockfile pinning",
    )
    p_wrap.add_argument("--policy", help="Path to pinmcp.policy.json")
    p_wrap.add_argument(
        "--mode",
        choices=("enforce", "audit"),
        default="enforce",
        help="enforce blocks violations; audit logs only (default: enforce)",
    )
    p_wrap.add_argument(
        "--block-severity",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="HIGH",
        help="Minimum scanner severity to filter from tools/list (default: HIGH)",
    )
    p_wrap.add_argument(
        "--no-scan",
        action="store_true",
        help="Disable OWASP MCP03 metadata scan on tools/list",
    )
    p_wrap.add_argument(
        "--audit-db",
        help="[Company] Path to local tamper-evident SQLite audit ledger",
    )
    p_wrap.add_argument("command", nargs=argparse.REMAINDER, help="MCP server command after --")
    p_wrap.set_defaults(func=_cmd_wrap)

    # license
    p_lic = sub.add_parser("license", help="Manage Polar.sh Team/Company license keys")
    lic_sub = p_lic.add_subparsers(dest="license_cmd", required=True)

    p_lic_act = lic_sub.add_parser("activate", help="Validate and cache a Polar license key")
    p_lic_act.add_argument("key", help="License key issued by Polar.sh")
    p_lic_act.set_defaults(func=_cmd_license_activate)

    p_lic_stat = lic_sub.add_parser("status", help="Show current license plan and cache state")
    p_lic_stat.add_argument("--online", action="store_true", help="Force re-validation with Polar")
    p_lic_stat.set_defaults(func=_cmd_license_status)

    p_lic_clr = lic_sub.add_parser("clear", help="Remove cached local license")
    p_lic_clr.set_defaults(func=_cmd_license_clear)

    # audit
    p_aud = sub.add_parser("audit", help="[Company] Verify or export local SQLite audit logs")
    aud_sub = p_aud.add_subparsers(dest="audit_cmd", required=True)

    p_aud_ver = aud_sub.add_parser("verify", help="Verify SHA-256 hash chain integrity")
    p_aud_ver.add_argument("--db", required=True, help="Path to SQLite audit database")
    p_aud_ver.set_defaults(func=_cmd_audit_verify)

    p_aud_exp = aud_sub.add_parser("export", help="Export audit ledger as JSONL or CSV")
    p_aud_exp.add_argument("--db", required=True, help="Path to SQLite audit database")
    p_aud_exp.add_argument("--format", choices=("jsonl", "csv"), default="jsonl")
    p_aud_exp.add_argument("--out", help="Write export to file instead of stdout")
    p_aud_exp.set_defaults(func=_cmd_audit_export)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except LicenseError as exc:
        print(f"[PinMCP] LICENSE REQUIRED: {exc}", file=sys.stderr)
        return 3
    except (MCPProbeError, ValueError, FileNotFoundError) as exc:
        print(f"[PinMCP] ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())