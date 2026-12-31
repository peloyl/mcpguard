from __future__ import annotations

import fnmatch
import posixpath
import re
import time
from collections import defaultdict, deque
from collections.abc import Callable
from typing import Any

from .audit import AuditLog
from .models import Action, Decision, ToolCall
from .policy import Policy, Rule

_SEVERITY={Action.ALLOW:0,Action.REQUIRE_APPROVAL:1,Action.DENY:2}

class Guard:
    """Evaluate tool calls against a policy.

    Precedence is fail-closed: among rules matching the tool name, the most
    restrictive action wins (deny > require_approval > allow). A failed
    argument constraint or an exceeded rate limit denies the call outright,
    whatever the rule action says. No matching rule -> policy default.
    """
    def __init__(self, policy: Policy, audit: AuditLog | None = None, clock: Callable[[],float]=time.monotonic):
        self.policy=policy; self.audit=audit; self._clock=clock
        self._calls: dict[str,deque[float]]=defaultdict(deque)
    def evaluate(self, call: ToolCall, *, record: bool = True) -> Decision:
        decision=self._evaluate(call)
        if record and self.audit is not None:
            self.audit.append({"type":"tool_call_decision","call":call.to_dict(),"decision":decision.to_dict()})
        return decision
    def _evaluate(self, call: ToolCall) -> Decision:
        if not call.tool.strip():
            return Decision(Action.DENY,call.tool,None,("empty tool name",))
        matching=[r for r in self.policy.rules if r.matches(call.tool)]
        if not matching:
            return Decision(self.policy.default,call.tool,None,(f"no rule matches {call.tool!r}; policy default applies",))
        # Constraint failures deny immediately, naming the rule that failed.
        for rule in matching:
            failures=self._check_constraints(rule,call)
            if failures:
                return Decision(Action.DENY,call.tool,rule.id,tuple(failures))
        winner=max(matching,key=lambda r:_SEVERITY[r.action])
        reasons=[f"rule {winner.id!r} matched {winner.tool!r} -> {winner.action.value}"]
        if len(matching)>1:
            reasons.append("matched rules: "+", ".join(r.id for r in matching)+" (most restrictive wins)")
        # Rate limits count calls that pass constraints; check after action resolution.
        for rule in matching:
            rl=rule.constraints.get("rate_limit")
            if rl and not self._rate_ok(rule,call,rl):
                return Decision(Action.DENY,call.tool,rule.id,
                    (f"rate limit exceeded for rule {rule.id!r}: max {rl['max']} per {rl['window_seconds']}s",))
        return Decision(winner.action,call.tool,winner.id,tuple(reasons))
    def _rate_ok(self, rule: Rule, call: ToolCall, rl: dict[str,Any]) -> bool:
        now=self._clock(); window=float(rl["window_seconds"]); limit=int(rl["max"])
        key=f"{rule.id}:{call.tool}:{call.agent or ''}"
        bucket=self._calls[key]
        while bucket and bucket[0]<=now-window: bucket.popleft()
        if len(bucket)>=limit: return False
        bucket.append(now); return True
    def _check_constraints(self, rule: Rule, call: ToolCall) -> list[str]:
        failures=[]; c=rule.constraints; args=call.arguments
        paths=c.get("paths")
        if paths:
            arg=str(paths.get("arg","path")); value=args.get(arg)
            if not isinstance(value,str) or not value:
                failures.append(f"rule {rule.id!r}: argument {arg!r} must be a non-empty path string")
            else:
                norm=_normalize_path(value)
                for pat in paths.get("deny") or []:
                    if _path_match(norm,str(pat)): failures.append(f"rule {rule.id!r}: path {value!r} matches denied pattern {pat!r}")
                allow=list(paths.get("allow") or [])
                if allow and not any(_path_match(norm,str(p)) for p in allow):
                    failures.append(f"rule {rule.id!r}: path {value!r} is outside the allowlist {allow}")
        command=c.get("command")
        if command:
            arg=str(command.get("arg","command")); value=args.get(arg)
            if not isinstance(value,str) or not value:
                failures.append(f"rule {rule.id!r}: argument {arg!r} must be a non-empty command string")
            else:
                lowered=value.lower()
                for bad in command.get("deny_substrings") or []:
                    if str(bad).lower() in lowered:
                        failures.append(f"rule {rule.id!r}: command contains denied substring {bad!r}")
                for pat in command.get("deny_regex") or []:
                    if re.search(str(pat),value):
                        failures.append(f"rule {rule.id!r}: command matches denied pattern {pat!r}")
        for name,spec in (c.get("arguments") or {}).items():
            if not isinstance(spec,dict): continue
            present=name in args; value=args.get(name)
            if spec.get("required") and not present:
                failures.append(f"rule {rule.id!r}: argument {name!r} is required"); continue
            if not present: continue
            if "equals" in spec and value!=spec["equals"]:
                failures.append(f"rule {rule.id!r}: argument {name!r} must equal {spec['equals']!r}")
            if "in" in spec and value not in list(spec["in"]):
                failures.append(f"rule {rule.id!r}: argument {name!r}={value!r} not in {list(spec['in'])}")
            if spec.get("regex") and not re.search(str(spec["regex"]),str(value)):
                failures.append(f"rule {rule.id!r}: argument {name!r} does not match {spec['regex']!r}")
            if spec.get("max_length") is not None and len(str(value))>int(spec["max_length"]):
                failures.append(f"rule {rule.id!r}: argument {name!r} exceeds max_length {spec['max_length']}")
            if spec.get("min") is not None and isinstance(value,(int,float)) and value<spec["min"]:
                failures.append(f"rule {rule.id!r}: argument {name!r} below min {spec['min']}")
            if spec.get("max") is not None and isinstance(value,(int,float)) and value>spec["max"]:
                failures.append(f"rule {rule.id!r}: argument {name!r} above max {spec['max']}")
        return failures

def _normalize_path(value: str) -> str:
    # Collapse ../ and ./ so allowlists cannot be escaped by traversal spelling.
    p=value.replace("\\","/")
    norm=posixpath.normpath(p)
    if p.startswith("/") and not norm.startswith("/"): norm="/"+norm
    return norm

def _path_match(path: str, pattern: str) -> bool:
    pat=pattern.replace("\\","/")
    if fnmatch.fnmatchcase(path,pat): return True
    # "/workspace/**" should also match "/workspace" itself and children at any depth.
    if pat.endswith("/**"):
        base=pat[:-3]
        return path==base or path.startswith(base+"/")
    # "**/.env" should match ".env" at the root too.
    return pat.startswith("**/") and fnmatch.fnmatchcase(path,pat[3:])
