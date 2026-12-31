import json

import pytest

from mcpguard.models import Action
from mcpguard.policy import Policy, PolicyError, load_policy


def test_from_dict_minimal():
    p = Policy.from_dict({"rules": [{"tool": "fs.read", "action": "allow"}]})
    assert p.default is Action.DENY
    assert p.rules[0].id == "rule-1"

def test_action_aliases():
    p = Policy.from_dict({"default": "ask", "rules": [{"tool": "x", "action": "require-approval"}]})
    assert p.default is Action.REQUIRE_APPROVAL
    assert p.rules[0].action is Action.REQUIRE_APPROVAL

@pytest.mark.parametrize("data", [
    {}, {"rules": []}, {"rules": [{"action": "allow"}]},
    {"rules": [{"tool": "x", "action": "maybe"}]},
    {"rules": [{"id": "a", "tool": "x"}, {"id": "a", "tool": "y"}]},
    {"rules": [{"tool": "x", "bogus": 1}]},
    {"bogus": 1, "rules": [{"tool": "x"}]},
    {"rules": [{"tool": "x", "constraints": {"nope": {}}}]},
    {"rules": [{"tool": "x", "constraints": {"rate_limit": {"max": 0, "window_seconds": 60}}}]},
    {"rules": [{"tool": "x", "constraints": {"command": {"deny_regex": ["("]}}}]},
])
def test_invalid_policies_rejected(data):
    with pytest.raises(PolicyError):
        Policy.from_dict(data)

def test_load_json_and_yaml(tmp_path):
    data = {"version": 1, "name": "t", "default": "deny",
            "rules": [{"id": "r", "tool": "fs.read*", "action": "allow",
                       "constraints": {"paths": {"arg": "path", "allow": ["/workspace/**"],
                                                  "deny": ["**/.env"]}}}]}
    jp = tmp_path / "p.json"; jp.write_text(json.dumps(data))
    yp = tmp_path / "p.yaml"; yp.write_text(
        "version: 1\nname: t\ndefault: deny\nrules:\n"
        "  - id: r\n    tool: \"fs.read*\"\n    action: allow\n"
        "    constraints:\n      paths:\n        arg: path\n"
        "        allow:\n          - \"/workspace/**\"\n"
        "        deny:\n          - \"**/.env\"\n")
    assert load_policy(jp).rules[0].constraints == load_policy(yp).rules[0].constraints

def test_example_policies_load():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    assert load_policy(root / "examples/policy.yaml").name == "workstation"
    assert load_policy(root / "examples/policy.json").name == "workstation"
