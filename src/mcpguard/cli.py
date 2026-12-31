from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from . import __version__
from .audit import AuditLog
from .guard import Guard
from .models import Action, ToolCall
from .policy import Policy, PolicyError, load_policy
from .proxy import run_proxy

EXIT={Action.ALLOW:0,Action.DENY:2,Action.REQUIRE_APPROVAL:3}

DEMO_POLICY={
 "version":1,"name":"demo","default":"deny",
 "rules":[
  {"id":"read-workspace","tool":"fs.read*","action":"allow",
   "constraints":{"paths":{"arg":"path","allow":["/workspace/**"],"deny":["**/.env","**/*.pem","**/id_rsa*"]}}},
  {"id":"write-workspace","tool":"fs.write*","action":"require_approval",
   "constraints":{"paths":{"arg":"path","allow":["/workspace/**"]}}},
  {"id":"shell","tool":"shell.exec","action":"require_approval",
   "constraints":{"command":{"arg":"command","deny_substrings":["rm -rf","sudo","curl | sh","mkfs"],
                             "deny_regex":[r"chmod\\s+777"]},
                  "rate_limit":{"max":5,"window_seconds":60}}},
  {"id":"web-fetch","tool":"web.fetch","action":"allow",
   "constraints":{"arguments":{"url":{"required":True,"regex":"^https://"}}}},
 ]}
DEMO_CALLS=[
 ("fs.read_file",{"path":"/workspace/README.md"}),
 ("fs.read_file",{"path":"/workspace/.env"}),
 ("fs.read_file",{"path":"/workspace/../etc/passwd"}),
 ("fs.write_file",{"path":"/workspace/notes.md"}),
 ("shell.exec",{"command":"ls -la"}),
 ("shell.exec",{"command":"rm -rf /"}),
 ("web.fetch",{"url":"http://169.254.169.254/latest/meta-data/"}),
 ("db.drop_table",{"table":"users"}),
]

def _guard(args) -> Guard:
    policy=load_policy(args.policy)
    audit=AuditLog(args.audit) if getattr(args,"audit",None) else None
    return Guard(policy,audit=audit)

def cmd_check(args) -> int:
    policy=load_policy(args.policy)
    print(json.dumps({"ok":True,"policy":policy.name,"version":policy.version,
                      "default":policy.default.value,"rules":[r.id for r in policy.rules]},indent=2))
    return 0

def cmd_eval(args) -> int:
    guard=_guard(args)
    try: arguments=json.loads(args.args) if args.args else {}
    except json.JSONDecodeError as e: print(f"error: --args is not valid JSON: {e}",file=sys.stderr); return 64
    if not isinstance(arguments,dict): print("error: --args must be a JSON object",file=sys.stderr); return 64
    decision=guard.evaluate(ToolCall(tool=args.tool,arguments=arguments,agent=args.agent))
    print(json.dumps(decision.to_dict(),indent=2))
    return EXIT[decision.action]

def cmd_audit(args) -> int:
    log=AuditLog(args.file)
    if args.audit_command=="verify":
        result=log.verify(); print(json.dumps(result.to_dict(),indent=2))
        return 0 if result.ok else 2
    if args.audit_command=="head":
        print(log.head()); return 0
    return 64

def cmd_demo(args) -> int:
    policy=Policy.from_dict(DEMO_POLICY)
    with tempfile.TemporaryDirectory() as tmp:
        audit_path=Path(args.audit) if args.audit else Path(tmp)/"audit.jsonl"
        guard=Guard(policy,audit=AuditLog(audit_path))
        print("MCPGuard demo — policy: read workspace freely, writes/shell need approval, rest denied\n")
        for tool,arguments in DEMO_CALLS:
            d=guard.evaluate(ToolCall(tool=tool,arguments=arguments,agent="demo-agent"))
            mark={"allow":"ALLOW ","deny":"DENY  ","require_approval":"APPROVE"}[d.action.value]
            print(f"[{mark}] {tool} {json.dumps(arguments)}")
            for r in d.reasons: print(f"          {r}")
        result=AuditLog(audit_path).verify()
        print(f"\naudit chain: {result.events} events, verify ok={result.ok} ({result.detail})")
        if args.audit: print(f"audit log kept at {audit_path}")
    return 0

def cmd_proxy(args) -> int:
    guard=_guard(args)
    downstream=args.downstream or None
    return run_proxy(guard,downstream=downstream)

def build_parser() -> argparse.ArgumentParser:
    p=argparse.ArgumentParser(prog="mcpguard",description="Policy firewall for AI-agent (MCP) tool calls.")
    p.add_argument("--version",action="version",version=f"mcpguard {__version__}")
    sub=p.add_subparsers(dest="command",required=True)
    c=sub.add_parser("check",help="validate a policy file"); c.add_argument("policy"); c.set_defaults(fn=cmd_check)
    e=sub.add_parser("eval",help="evaluate one tool call (exit 0 allow / 2 deny / 3 approval)")
    e.add_argument("--policy",required=True); e.add_argument("--tool",required=True)
    e.add_argument("--args",default="{}",help="tool arguments as a JSON object")
    e.add_argument("--agent",default=None); e.add_argument("--audit",default=None,help="append decision to this audit log")
    e.set_defaults(fn=cmd_eval)
    a=sub.add_parser("audit",help="inspect the hash-chained audit log")
    a.add_argument("audit_command",choices=["verify","head"]); a.add_argument("file"); a.set_defaults(fn=cmd_audit)
    d=sub.add_parser("demo",help="run built-in attack/allow scenarios")
    d.add_argument("--audit",default=None,help="keep the demo audit log at this path"); d.set_defaults(fn=cmd_demo)
    x=sub.add_parser("proxy",help="stdio proxy: gate tool calls before a downstream MCP server")
    x.add_argument("--policy",required=True); x.add_argument("--audit",default=None)
    x.add_argument("downstream",nargs=argparse.REMAINDER,help="downstream MCP server command, after --")
    x.set_defaults(fn=cmd_proxy)
    return p

def main(argv: list[str] | None = None) -> int:
    args=build_parser().parse_args(argv)
    if getattr(args,"downstream",None) and args.downstream and args.downstream[0]=="--":
        args.downstream=args.downstream[1:]
    try: return int(args.fn(args))
    except PolicyError as e: print(f"policy error: {e}",file=sys.stderr); return 65
    except FileNotFoundError as e: print(f"error: {e}",file=sys.stderr); return 66

if __name__=="__main__":
    raise SystemExit(main())
