import io
import json

from mcpguard.cli import main
from mcpguard.guard import Guard
from mcpguard.policy import Policy
from mcpguard.proxy import evaluate_payload, run_proxy

POLICY = Policy.from_dict({"default": "deny", "rules": [
    {"id": "read", "tool": "fs.read*", "action": "allow",
     "constraints": {"paths": {"arg": "path", "allow": ["/workspace/**"], "deny": ["**/.env"]}}}]})

def _policy_file(tmp_path):
    p = tmp_path / "policy.json"
    p.write_text(json.dumps({"default": "deny", "rules": [
        {"id": "read", "tool": "fs.read*", "action": "allow",
         "constraints": {"paths": {"arg": "path", "allow": ["/workspace/**"], "deny": ["**/.env"]}}}]}))
    return str(p)

def test_cli_check_and_eval_exit_codes(tmp_path, capsys):
    pf = _policy_file(tmp_path)
    assert main(["check", pf]) == 0
    assert main(["eval", "--policy", pf, "--tool", "fs.read_file",
                 "--args", '{"path": "/workspace/a.txt"}']) == 0
    assert main(["eval", "--policy", pf, "--tool", "fs.read_file",
                 "--args", '{"path": "/workspace/.env"}']) == 2
    out = capsys.readouterr().out
    assert '"action": "deny"' in out

def test_cli_demo_runs(capsys):
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "DENY" in out and "audit chain" in out

def test_cli_audit_verify(tmp_path, capsys):
    pf = _policy_file(tmp_path); audit = str(tmp_path / "a.jsonl")
    assert main(["eval", "--policy", pf, "--tool", "fs.read_file",
                 "--args", '{"path": "/workspace/a.txt"}', "--audit", audit]) == 0
    assert main(["audit", "verify", audit]) == 0
    assert main(["audit", "head", audit]) == 0

def test_mcp_envelope_payload():
    payload = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
               "params": {"name": "fs.read_file", "arguments": {"path": "/workspace/.env"}}}
    assert evaluate_payload(Guard(POLICY), payload)["action"] == "deny"

def test_proxy_blocks_and_allows_without_downstream():
    lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "fs.read_file", "arguments": {"path": "/workspace/a.txt"}}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "fs.read_file", "arguments": {"path": "/workspace/.env"}}}),
        "not json",
    ]
    out = io.StringIO()
    assert run_proxy(Guard(POLICY), stdin=io.StringIO("\n".join(lines)), stdout=out) == 0
    responses = [json.loads(l) for l in out.getvalue().splitlines()]
    assert responses[0]["mcpguard"]["action"] == "allow"
    assert responses[1]["error"]["data"]["mcpguard"]["action"] == "deny"
    assert responses[1]["id"] == 2
    assert responses[2]["error"]["code"] == -32700
