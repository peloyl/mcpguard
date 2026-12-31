from __future__ import annotations

import json
import subprocess
import sys
from typing import Any, TextIO

from .guard import Guard
from .models import Action, ToolCall


def evaluate_payload(guard: Guard, payload: dict[str,Any]) -> dict[str,Any]:
    """Evaluate one tool-call JSON payload (plain or MCP tools/call envelope)."""
    call=ToolCall.from_dict(payload)
    return guard.evaluate(call).to_dict()

def _blocked_response(payload: dict[str,Any], decision: dict[str,Any]) -> dict[str,Any]:
    reasons="; ".join(decision.get("reasons") or [])
    return {"jsonrpc":"2.0","id":payload.get("id"),
            "error":{"code":-32001,"message":f"MCPGuard {decision['action']}: {reasons}",
                     "data":{"mcpguard":decision}}}

def run_proxy(guard: Guard, downstream: list[str] | None = None,
              stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    """Line-delimited JSON proxy.

    Each stdin line is a tool call (plain or MCP tools/call). Allowed calls are
    forwarded verbatim to the downstream MCP server command (if given) and its
    response line is relayed; without a downstream, the decision itself is
    printed. Denied / approval-required calls never reach downstream and get a
    JSON-RPC error carrying the decision. Non-tool-call messages pass through.
    MVP limitation: synchronous, one in-flight request at a time.
    """
    stdin=stdin or sys.stdin; stdout=stdout or sys.stdout
    proc=None
    if downstream:
        proc=subprocess.Popen(downstream,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
    try:
        for line in stdin:
            line=line.strip()
            if not line: continue
            try: payload=json.loads(line)
            except json.JSONDecodeError:
                stdout.write(json.dumps({"jsonrpc":"2.0","id":None,"error":{"code":-32700,"message":"MCPGuard: invalid JSON"}})+"\n"); stdout.flush(); continue
            is_call=isinstance(payload,dict) and (payload.get("method")=="tools/call" or "tool" in payload)
            if not is_call:
                _forward(proc,line,stdout); continue
            decision=evaluate_payload(guard,payload)
            if decision["action"]!=Action.ALLOW.value:
                stdout.write(json.dumps(_blocked_response(payload,decision))+"\n"); stdout.flush(); continue
            if proc is None:
                stdout.write(json.dumps({"mcpguard":decision,"forwarded":False})+"\n"); stdout.flush()
            else:
                _forward(proc,line,stdout)
    finally:
        if proc is not None:
            try:
                if proc.stdin: proc.stdin.close()
                proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired): proc.kill()
    return 0

def _forward(proc, line: str, stdout: TextIO) -> None:
    if proc is None:
        stdout.write(line+"\n"); stdout.flush(); return
    assert proc.stdin and proc.stdout
    proc.stdin.write(line+"\n"); proc.stdin.flush()
    response=proc.stdout.readline()
    if response: stdout.write(response); stdout.flush()
