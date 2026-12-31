from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Action(enum.Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"
    @classmethod
    def parse(cls, value: str) -> Action:
        aliases={"approval":"require_approval","require-approval":"require_approval","ask":"require_approval"}
        v=aliases.get(str(value).strip().lower(), str(value).strip().lower())
        try: return cls(v)
        except ValueError: raise ValueError(f"unknown action: {value!r} (expected allow, deny, require_approval)") from None

@dataclass(frozen=True)
class ToolCall:
    tool: str
    arguments: dict[str, Any] = field(default_factory=dict)
    agent: str | None = None
    session: str | None = None
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ToolCall:
        # Accept plain {tool, arguments} and MCP JSON-RPC tools/call envelopes.
        if data.get("method") == "tools/call" and isinstance(data.get("params"), dict):
            p=data["params"]; return cls(tool=str(p.get("name","")), arguments=dict(p.get("arguments") or {}), agent=data.get("agent"), session=data.get("session"))
        tool=data.get("tool") or data.get("name") or ""
        args=data.get("arguments") or data.get("args") or {}
        if not isinstance(args, dict): raise TypeError("arguments must be an object")
        return cls(tool=str(tool), arguments=dict(args), agent=data.get("agent"), session=data.get("session"))
    def to_dict(self): return {"tool":self.tool,"arguments":self.arguments,"agent":self.agent,"session":self.session}

@dataclass(frozen=True)
class Decision:
    action: Action
    tool: str
    rule_id: str | None
    reasons: tuple[str, ...] = ()
    @property
    def allowed(self): return self.action is Action.ALLOW
    def to_dict(self): return {"action":self.action.value,"allowed":self.allowed,"tool":self.tool,"rule_id":self.rule_id,"reasons":list(self.reasons)}
