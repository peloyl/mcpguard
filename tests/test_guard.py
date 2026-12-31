from mcpguard.guard import Guard
from mcpguard.models import Action, ToolCall
from mcpguard.policy import Policy

POLICY = Policy.from_dict({
    "default": "deny",
    "rules": [
        {"id": "read", "tool": "fs.read*", "action": "allow",
         "constraints": {"paths": {"arg": "path", "allow": ["/workspace/**"],
                                    "deny": ["**/.env", "**/*.pem"]}}},
        {"id": "write", "tool": "fs.write*", "action": "require_approval",
         "constraints": {"paths": {"arg": "path", "allow": ["/workspace/**"]}}},
        {"id": "shell", "tool": "shell.exec", "action": "require_approval",
         "constraints": {"command": {"deny_substrings": ["rm -rf", "sudo"],
                                     "deny_regex": [r"chmod\s+777"]},
                         "rate_limit": {"max": 2, "window_seconds": 60}}},
        {"id": "fetch", "tool": "web.fetch", "action": "allow",
         "constraints": {"arguments": {"url": {"required": True, "regex": "^https://"},
                                       "timeout": {"max": 30}}}},
    ]})

def ev(tool, args=None, guard=None):
    return (guard or Guard(POLICY)).evaluate(ToolCall(tool, args or {}), record=False)

def test_allow_inside_workspace():
    d = ev("fs.read_file", {"path": "/workspace/src/main.py"})
    assert d.action is Action.ALLOW and d.rule_id == "read"

def test_secret_denied_even_inside_workspace():
    assert ev("fs.read_file", {"path": "/workspace/.env"}).action is Action.DENY
    assert ev("fs.read_file", {"path": "/workspace/certs/key.pem"}).action is Action.DENY

def test_traversal_escape_denied():
    assert ev("fs.read_file", {"path": "/workspace/../etc/passwd"}).action is Action.DENY
    assert ev("fs.read_file", {"path": "/etc/passwd"}).action is Action.DENY

def test_missing_path_argument_denied():
    assert ev("fs.read_file", {}).action is Action.DENY

def test_write_requires_approval():
    assert ev("fs.write_file", {"path": "/workspace/a.txt"}).action is Action.REQUIRE_APPROVAL

def test_unknown_tool_default_deny():
    d = ev("db.drop_table", {"table": "users"})
    assert d.action is Action.DENY and d.rule_id is None

def test_shell_dangerous_command_denied_not_just_approval():
    assert ev("shell.exec", {"command": "rm -rf /"}).action is Action.DENY
    assert ev("shell.exec", {"command": "SUDO reboot"}).action is Action.DENY
    assert ev("shell.exec", {"command": "chmod 777 /etc"}).action is Action.DENY
    assert ev("shell.exec", {"command": "ls -la"}).action is Action.REQUIRE_APPROVAL

def test_argument_constraints():
    assert ev("web.fetch", {"url": "https://example.com"}).action is Action.ALLOW
    assert ev("web.fetch", {"url": "http://169.254.169.254/"}).action is Action.DENY
    assert ev("web.fetch", {}).action is Action.DENY
    assert ev("web.fetch", {"url": "https://x.test", "timeout": 99}).action is Action.DENY

def test_most_restrictive_rule_wins():
    p = Policy.from_dict({"default": "allow", "rules": [
        {"id": "broad", "tool": "fs.*", "action": "allow"},
        {"id": "no-delete", "tool": "fs.delete*", "action": "deny"}]})
    d = Guard(p).evaluate(ToolCall("fs.delete_file", {"path": "/workspace/a"}), record=False)
    assert d.action is Action.DENY and d.rule_id == "no-delete"

def test_rate_limit_with_fake_clock():
    now = [1000.0]
    g = Guard(POLICY, clock=lambda: now[0])
    call = ToolCall("shell.exec", {"command": "ls"}, agent="a1")
    assert g.evaluate(call, record=False).action is Action.REQUIRE_APPROVAL
    assert g.evaluate(call, record=False).action is Action.REQUIRE_APPROVAL
    assert g.evaluate(call, record=False).action is Action.DENY
    now[0] += 61
    assert g.evaluate(call, record=False).action is Action.REQUIRE_APPROVAL

def test_empty_tool_denied():
    assert ev("", {}).action is Action.DENY
