from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Action
from .yamlmini import YamlError
from .yamlmini import parse as yaml_parse


class PolicyError(ValueError): pass

@dataclass(frozen=True)
class Rule:
    id: str
    tool: str
    action: Action
    constraints: dict[str, Any] = field(default_factory=dict)
    description: str = ""
    def matches(self, tool: str) -> bool:
        return fnmatch.fnmatchcase(tool, self.tool)

@dataclass(frozen=True)
class Policy:
    rules: tuple[Rule, ...]
    default: Action = Action.DENY
    version: int = 1
    name: str = "policy"
    @classmethod
    def from_dict(cls, data: Any) -> Policy:
        if not isinstance(data, dict): raise PolicyError("policy must be a mapping")
        unknown=set(data)-{"version","name","default","rules"}
        if unknown: raise PolicyError(f"unknown policy keys: {sorted(unknown)}")
        try: default=Action.parse(data.get("default","deny"))
        except ValueError as e: raise PolicyError(str(e)) from None
        raw_rules=data.get("rules")
        if not isinstance(raw_rules, list) or not raw_rules: raise PolicyError("policy.rules must be a non-empty list")
        rules=[]; seen=set()
        for i,raw in enumerate(raw_rules):
            if not isinstance(raw, dict): raise PolicyError(f"rules[{i}] must be a mapping")
            unknown=set(raw)-{"id","tool","action","constraints","description"}
            if unknown: raise PolicyError(f"rules[{i}] unknown keys: {sorted(unknown)}")
            rid=str(raw.get("id") or f"rule-{i+1}")
            if rid in seen: raise PolicyError(f"duplicate rule id: {rid}")
            seen.add(rid)
            tool=raw.get("tool")
            if not isinstance(tool,str) or not tool.strip(): raise PolicyError(f"rules[{i}].tool is required")
            try: action=Action.parse(raw.get("action","deny"))
            except ValueError as e: raise PolicyError(f"rules[{i}]: {e}") from None
            constraints=raw.get("constraints") or {}
            if not isinstance(constraints,dict): raise PolicyError(f"rules[{i}].constraints must be a mapping")
            _validate_constraints(rid,constraints)
            rules.append(Rule(id=rid,tool=tool,action=action,constraints=constraints,description=str(raw.get("description") or "")))
        return cls(rules=tuple(rules),default=default,version=int(data.get("version",1)),name=str(data.get("name") or "policy"))

def _validate_constraints(rid: str, c: dict[str,Any]) -> None:
    unknown=set(c)-{"paths","command","arguments","rate_limit"}
    if unknown: raise PolicyError(f"rule {rid}: unknown constraints {sorted(unknown)}")
    rl=c.get("rate_limit")
    if rl is not None and (not isinstance(rl,dict) or int(rl.get("max",0))<1 or float(rl.get("window_seconds",0))<=0):
        raise PolicyError(f"rule {rid}: rate_limit needs max>=1 and window_seconds>0")
    for section in ("paths","command"):
        if c.get(section) is not None and not isinstance(c[section],dict):
            raise PolicyError(f"rule {rid}: constraints.{section} must be a mapping")
    args=c.get("arguments")
    if args is not None and not isinstance(args,dict):
        raise PolicyError(f"rule {rid}: constraints.arguments must be a mapping")
    # Compile regexes early so a bad policy fails at load, not mid-call.
    patterns=[]
    cmd=c.get("command") or {}
    patterns += list(cmd.get("deny_regex") or [])
    for spec in (args or {}).values():
        if isinstance(spec,dict) and spec.get("regex"): patterns.append(spec["regex"])
    for p in patterns:
        try: re.compile(str(p))
        except re.error as e: raise PolicyError(f"rule {rid}: invalid regex {p!r}: {e}") from None

def load_policy(path: str | Path) -> Policy:
    p=Path(path); text=p.read_text(encoding="utf-8")
    suffix=p.suffix.lower()
    try:
        if suffix==".json": data=json.loads(text)
        elif suffix in (".yaml",".yml"): data=yaml_parse(text)
        else:
            try: data=json.loads(text)
            except json.JSONDecodeError: data=yaml_parse(text)
    except (json.JSONDecodeError,YamlError) as e:
        raise PolicyError(f"{p}: {e}") from None
    return Policy.from_dict(data)
