import json

from mcpguard.audit import AuditLog
from mcpguard.guard import Guard
from mcpguard.models import ToolCall
from mcpguard.policy import Policy


def test_chain_appends_and_verifies(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append({"n": 1}); log.append({"n": 2}); log.append({"n": 3})
    result = log.verify()
    assert result.ok and result.events == 3
    assert log.head() != "GENESIS"

def test_empty_and_missing_log_verify(tmp_path):
    assert AuditLog(tmp_path / "nope.jsonl").verify().ok

def test_tampered_record_detected(tmp_path):
    path = tmp_path / "audit.jsonl"; log = AuditLog(path)
    for i in range(3): log.append({"n": i})
    lines = path.read_text().splitlines()
    rec = json.loads(lines[1]); rec["event"]["n"] = 999
    lines[1] = json.dumps(rec, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    result = log.verify()
    assert not result.ok and result.broken_at == 2

def test_deleted_record_detected(tmp_path):
    path = tmp_path / "audit.jsonl"; log = AuditLog(path)
    for i in range(3): log.append({"n": i})
    lines = path.read_text().splitlines()
    path.write_text("\n".join([lines[0], lines[2]]) + "\n")
    assert not log.verify().ok

def test_guard_records_decisions(tmp_path):
    path = tmp_path / "audit.jsonl"
    policy = Policy.from_dict({"rules": [{"id": "r", "tool": "fs.read*", "action": "allow"}]})
    guard = Guard(policy, audit=AuditLog(path))
    guard.evaluate(ToolCall("fs.read_file", {"path": "/workspace/a"}))
    guard.evaluate(ToolCall("db.drop", {}))
    result = AuditLog(path).verify()
    assert result.ok and result.events == 2
    events = [json.loads(l)["event"] for l in path.read_text().splitlines()]
    assert events[0]["decision"]["action"] == "allow"
    assert events[1]["decision"]["action"] == "deny"
