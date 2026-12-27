"""Cross-platform MCP STDIO JSON-RPC 2.0 server prober."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from typing import Any

from pinmcp import __version__


class MCPProbeError(RuntimeError):
    """Raised when an MCP STDIO server fails to respond validly."""


def _reader_worker(stream: Any, out_queue: queue.Queue[str | None]) -> None:
    try:
        for line in stream:
            out_queue.put(line)
    finally:
        out_queue.put(None)


def _send_jsonrpc(proc: subprocess.Popen[str], payload: dict[str, Any]) -> None:
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
    proc.stdin.flush()


def _wait_for_response(
    out_queue: queue.Queue[str | None],
    expected_id: int,
    timeout: float,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise MCPProbeError(
                f"Timed out after {timeout:.1f}s waiting for JSON-RPC id={expected_id}."
            )
        try:
            line = out_queue.get(timeout=remaining)
        except queue.Empty as exc:
            raise MCPProbeError(
                f"Timed out after {timeout:.1f}s waiting for JSON-RPC id={expected_id}."
            ) from exc

        if line is None:
            raise MCPProbeError("MCP server closed stdout before responding.")

        stripped = line.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError:
            # Ignore stray non-JSON startup logs written to stdout
            continue

        if isinstance(msg, dict) and msg.get("id") == expected_id:
            if "error" in msg:
                raise MCPProbeError(f"MCP server returned JSON-RPC error: {msg['error']}")
            return msg


def probe_stdio_server(
    command: list[str],
    timeout: float = 15.0,
    protocol_version: str = "2026-07-28",
) -> list[dict[str, Any]]:
    """Launch an MCP STDIO server, complete handshake, and fetch all tools."""
    if not command:
        raise MCPProbeError("No MCP server command provided.")

    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )

    out_queue: queue.Queue[str | None] = queue.Queue()
    reader = threading.Thread(
        target=_reader_worker, args=(proc.stdout, out_queue), daemon=True
    )
    reader.start()

    try:
        # 1. Initialize handshake
        _send_jsonrpc(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": protocol_version,
                    "capabilities": {},
                    "clientInfo": {"name": "pinmcp", "version": __version__},
                },
            },
        )
        _wait_for_response(out_queue, expected_id=1, timeout=timeout)

        # 2. Initialized notification
        _send_jsonrpc(
            proc,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
        )

        # 3. Paginated tools/list
        all_tools: list[dict[str, Any]] = []
        cursor: str | None = None
        req_id = 2

        while True:
            req: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/list",
            }
            if cursor is not None:
                req["params"] = {"cursor": cursor}

            _send_jsonrpc(proc, req)
            resp = _wait_for_response(out_queue, expected_id=req_id, timeout=timeout)
            result = resp.get("result", {})
            tools = result.get("tools", [])
            if not isinstance(tools, list):
                raise MCPProbeError("Malformed tools/list response: 'tools' is not a list.")
            all_tools.extend(tools)

            cursor = result.get("nextCursor")
            if not cursor:
                break
            req_id += 1

        return all_tools
    finally:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()