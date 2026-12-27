"""Zero-cloud real-time STDIO firewall proxy for MCP servers."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from typing import Any, TextIO

from pinmcp.audit import AuditLogger
from pinmcp.canon import fingerprint_tool
from pinmcp.policy import FirewallPolicy, evaluate_tool_call
from pinmcp.scanner import SEVERITY_RANK, scan_tool

FIREWALL_BLOCK_ERROR_CODE = -32001


@dataclass
class ProxyConfig:
    server_name: str
    command: list[str]
    locked_tools: dict[str, dict[str, str]] | None = None
    policy: FirewallPolicy = field(default_factory=FirewallPolicy)
    mode: str = "enforce"  # "enforce" or "audit"
    scan_on_list: bool = True
    block_severity: str = "HIGH"
    shutdown_grace_seconds: float = 3.0
    audit_logger: AuditLogger | None = None


def _jsonrpc_firewall_error(
    req_id: Any,
    rule_id: str,
    reason: str,
    tool_name: str,
) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": FIREWALL_BLOCK_ERROR_CODE,
            "message": f"[PinMCP Firewall {rule_id}] Blocked call to '{tool_name}': {reason}",
            "data": {
                "firewall": "pinmcp",
                "rule_id": rule_id,
                "tool": tool_name,
                "reason": reason,
            },
        },
    }


def run_stdio_proxy(
    config: ProxyConfig,
    client_in: TextIO | None = None,
    client_out: TextIO | None = None,
    log_err: TextIO | None = None,
) -> int:
    """Run transparent STDIO firewall proxy between MCP client and server subprocess."""
    if not config.command:
        raise ValueError("No MCP server command provided to pinmcp wrap.")
    if config.mode not in ("enforce", "audit"):
        raise ValueError("mode must be 'enforce' or 'audit'.")

    in_stream = client_in if client_in is not None else sys.stdin
    out_stream = client_out if client_out is not None else sys.stdout
    err_stream = log_err if log_err is not None else sys.stderr

    proc = subprocess.Popen(
        config.command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    assert proc.stdin is not None
    assert proc.stdout is not None
    assert proc.stderr is not None

    state_lock = threading.Lock()
    out_lock = threading.Lock()
    log_lock = threading.Lock()

    pending_requests: dict[Any, str] = {}
    blocked_tools_runtime: dict[str, str] = {}
    severity_threshold = SEVERITY_RANK[config.block_severity]

    def log(msg: str) -> None:
        with log_lock:
            err_stream.write(msg + "\n")
            err_stream.flush()

    def audit(
        event_type: str,
        tool_name: str,
        action: str,
        rule_id: str = "",
        reason: str = "",
        arguments: Any = None,
    ) -> None:
        if config.audit_logger is not None:
            config.audit_logger.record(
                server_name=config.server_name,
                event_type=event_type,
                tool_name=tool_name,
                action=action,
                rule_id=rule_id,
                reason=reason,
                arguments=arguments,
            )

    def write_client(payload_line: str) -> None:
        with out_lock:
            out_stream.write(payload_line)
            if not payload_line.endswith("\n"):
                out_stream.write("\n")
            out_stream.flush()

    def verify_listed_tool(tool: dict[str, Any]) -> tuple[bool, str | None]:
        name = str(tool.get("name", "<unnamed>"))
        if config.locked_tools is not None:
            expected = config.locked_tools.get(name)
            if expected is None:
                return False, f"Unpinned tool '{name}' not present in lockfile"
            actual = fingerprint_tool(tool)
            if actual["sha256"] != expected["sha256"]:
                return (
                    False,
                    f"Rug-pull / SHA-256 mismatch on '{name}' "
                    f"(expected {expected['sha256'][:12]}, got {actual['sha256'][:12]})",
                )

        if config.scan_on_list:
            findings = scan_tool(tool)
            severe = [
                f for f in findings if SEVERITY_RANK.get(f.severity, 0) >= severity_threshold
            ]
            if severe:
                top = severe[0]
                return False, f"OWASP MCP03 finding {top.rule_id} [{top.severity}]: {top.message}"

        return True, None

    def client_to_server_loop() -> None:
        try:
            for raw_line in in_stream:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped)
                except json.JSONDecodeError:
                    log("[PinMCP WARN] Dropping malformed non-JSON line from client.")
                    continue

                if isinstance(msg, dict):
                    method = msg.get("method")
                    req_id = msg.get("id")

                    if method == "tools/call":
                        params = msg.get("params") or {}
                        tool_name = str(params.get("name", ""))
                        arguments = params.get("arguments", {})

                        deny_rule: str | None = None
                        deny_reason: str | None = None

                        with state_lock:
                            runtime_block = blocked_tools_runtime.get(tool_name)

                        if runtime_block is not None:
                            deny_rule = "FW-LOCK"
                            deny_reason = runtime_block
                        elif (
                            config.locked_tools is not None
                            and tool_name not in config.locked_tools
                        ):
                            deny_rule = "FW-LOCK"
                            deny_reason = (
                                f"Unpinned tool '{tool_name}' is not present in lockfile."
                            )
                        else:
                            decision = evaluate_tool_call(
                                config.policy, tool_name, arguments
                            )
                            if not decision.allowed:
                                deny_rule = decision.rule_id or "FW-POLICY"
                                deny_reason = decision.reason or "Blocked by policy."

                        if deny_rule is not None and deny_reason is not None:
                            tag = "BLOCK" if config.mode == "enforce" else "AUDIT"
                            log(
                                f"[PinMCP {tag}] server={config.server_name} "
                                f"tool={tool_name} rule={deny_rule}: {deny_reason}"
                            )
                            audit(
                                event_type="tools/call",
                                tool_name=tool_name,
                                action=tag,
                                rule_id=deny_rule,
                                reason=deny_reason,
                                arguments=arguments,
                            )
                            if config.mode == "enforce":
                                if req_id is not None:
                                    err_resp = _jsonrpc_firewall_error(
                                        req_id=req_id,
                                        rule_id=deny_rule,
                                        reason=deny_reason,
                                        tool_name=tool_name,
                                    )
                                    write_client(
                                        json.dumps(err_resp, separators=(",", ":"))
                                    )
                                continue
                        else:
                            audit(
                                event_type="tools/call",
                                tool_name=tool_name,
                                action="ALLOW",
                                rule_id="PASS",
                                reason="Allowed by lockfile and policy",
                                arguments=arguments,
                            )

                    if req_id is not None and isinstance(method, str):
                        with state_lock:
                            pending_requests[req_id] = method

                try:
                    proc.stdin.write(stripped + "\n")
                    proc.stdin.flush()
                except BrokenPipeError:
                    break
        finally:
            try:
                if not proc.stdin.closed:
                    proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=config.shutdown_grace_seconds)
            except subprocess.TimeoutExpired:
                proc.terminate()

    def server_to_client_loop() -> None:
        for raw_line in proc.stdout:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError:
                log(f"[PinMCP WARN] Ignored non-JSON stdout line from server: {stripped[:120]}")
                continue

            if isinstance(msg, dict):
                if msg.get("method") == "notifications/tools/list_changed":
                    alert_msg = (
                        f"server={config.server_name} emitted "
                        "notifications/tools/list_changed; next tools/list will be re-verified."
                    )
                    log(f"[PinMCP ALERT] {alert_msg}")
                    audit(
                        event_type="notification",
                        tool_name="*",
                        action="ALERT",
                        rule_id="MCP-DRIFT",
                        reason=alert_msg,
                    )

                req_id = msg.get("id")
                req_method: str | None = None
                if req_id is not None:
                    with state_lock:
                        req_method = pending_requests.pop(req_id, None)

                if req_method == "tools/list" and isinstance(msg.get("result"), dict):
                    tools = msg["result"].get("tools")
                    if isinstance(tools, list):
                        filtered_tools: list[dict[str, Any]] = []
                        for tool in tools:
                            if not isinstance(tool, dict):
                                continue
                            tool_name = str(tool.get("name", "<unnamed>"))
                            ok, reason = verify_listed_tool(tool)
                            if ok:
                                with state_lock:
                                    blocked_tools_runtime.pop(tool_name, None)
                                filtered_tools.append(tool)
                            else:
                                assert reason is not None
                                tag = "BLOCK" if config.mode == "enforce" else "AUDIT"
                                log(
                                    f"[PinMCP {tag}] server={config.server_name} "
                                    f"tools/list filtered '{tool_name}': {reason}"
                                )
                                audit(
                                    event_type="tools/list",
                                    tool_name=tool_name,
                                    action=tag,
                                    rule_id="FW-LIST",
                                    reason=reason,
                                )
                                if config.mode == "enforce":
                                    with state_lock:
                                        blocked_tools_runtime[tool_name] = reason
                                else:
                                    filtered_tools.append(tool)

                        msg["result"]["tools"] = filtered_tools
                        write_client(json.dumps(msg, separators=(",", ":")))
                        continue

            write_client(stripped)

    def stderr_passthrough_loop() -> None:
        for line in proc.stderr:
            with log_lock:
                err_stream.write(line)
                err_stream.flush()

    mode_label = config.mode.upper()
    lock_label = (
        f"{len(config.locked_tools)} pinned tool(s)"
        if config.locked_tools is not None
        else "lockfile disabled"
    )
    log(f"[PinMCP] Firewall active ({mode_label}) for '{config.server_name}' ({lock_label}).")

    client_thread = threading.Thread(target=client_to_server_loop, daemon=True)
    server_thread = threading.Thread(target=server_to_client_loop, daemon=True)
    stderr_thread = threading.Thread(target=stderr_passthrough_loop, daemon=True)

    client_thread.start()
    server_thread.start()
    stderr_thread.start()

    server_thread.join()
    stderr_thread.join()

    try:
        return proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.wait()