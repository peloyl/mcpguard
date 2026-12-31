# MCPGuard

**A policy firewall between your AI agent and its tools.**

Agents don't ask permission. They read the `.env`, they run the shell command, they fetch the metadata endpoint — because the tool was there and nothing said no. MCPGuard is the thing that says no: every tool call is evaluated against a policy you wrote, *before* it executes, and every decision lands in a tamper-evident audit log you can verify later.

```
agent ──▶ MCPGuard ──▶ MCP server / tools
             │
             ├─ allow              → forwarded
             ├─ require_approval   → held for a human
             └─ deny               → blocked, logged, explained
```

## Why

Tool access is the whole power of an agent — and the whole risk. Prompt-level instructions ("please don't read secrets") are suggestions. MCPGuard moves the boundary into code:

- **Fail-closed by default.** No matching rule means deny, unless you explicitly say otherwise.
- **Most restrictive rule wins.** A broad `fs.* allow` can never override a specific `fs.delete* deny`.
- **Constraints, not just tool names.** Path allowlists that traversal can't escape, command denylists, argument bounds, per-tool rate limits.
- **Decisions you can audit.** Every evaluation is appended to a hash-chained log; edit, delete or reorder a record and verification breaks at exactly that point.
- **Zero dependencies.** Pure Python standard library. YAML policies are parsed by a small built-in subset parser; JSON works too.

## Quick start

```bash
pip install mcpguard        # or: pip install -e . from a clone
mcpguard demo               # watch it allow, hold and block 8 calls
```

```
[ALLOW ] fs.read_file {"path": "/workspace/README.md"}
[DENY  ] fs.read_file {"path": "/workspace/.env"}
[DENY  ] fs.read_file {"path": "/workspace/../etc/passwd"}
[APPROVE] fs.write_file {"path": "/workspace/notes.md"}
[DENY  ] shell.exec {"command": "rm -rf /"}
[DENY  ] web.fetch {"url": "http://169.254.169.254/latest/meta-data/"}
audit chain: 8 events, verify ok=True (chain intact)
```

## Policy in 30 seconds

```yaml
version: 1
name: workstation
default: deny
rules:
  - id: read-workspace
    tool: "fs.read*"
    action: allow
    constraints:
      paths:
        arg: path
        allow: ["/workspace/**"]
        deny: ["**/.env", "**/*.pem", "**/id_rsa*"]
  - id: shell
    tool: shell.exec
    action: require_approval
    constraints:
      command:
        deny_substrings: ["rm -rf", "sudo"]
      rate_limit: {max: 5, window_seconds: 60}
```

Tool names support `fnmatch` globs (`fs.read*`, `db.*`). Actions are `allow`, `deny` and `require_approval`. A failed constraint denies the call outright — `rm -rf` doesn't get "held for approval", it gets blocked. Full reference: [docs/policy-reference.md](docs/policy-reference.md). Runnable examples: [examples/](examples/).

## CLI

```bash
mcpguard check examples/policy.yaml
mcpguard eval --policy examples/policy.yaml --tool fs.read_file \
              --args '{"path": "/workspace/.env"}'        # exit 2 = deny
mcpguard eval --policy examples/policy.yaml --tool shell.exec \
              --args '{"command": "ls"}' --audit audit.jsonl
mcpguard audit verify audit.jsonl
mcpguard audit head audit.jsonl     # anchor this hash somewhere external
```

Exit codes are scriptable: `0` allow, `2` deny, `3` approval required.

## Guard a real MCP server

`proxy` sits on stdio between the agent host and a downstream MCP server. Allowed `tools/call` requests are forwarded verbatim; blocked ones never reach the server and return a JSON-RPC error carrying the decision and its reasons.

```bash
mcpguard proxy --policy examples/policy.yaml --audit audit.jsonl -- \
  npx -y @modelcontextprotocol/server-filesystem /workspace
```

Without a downstream command, the proxy prints decisions instead — handy for dry-running a policy against recorded traffic.

## Python API

```python
from mcpguard import Guard, ToolCall, load_policy, AuditLog

guard = Guard(load_policy("policy.yaml"), audit=AuditLog("audit.jsonl"))
decision = guard.evaluate(ToolCall("fs.read_file", {"path": "/workspace/.env"}))
decision.action    # Action.DENY
decision.reasons   # ("rule 'read-workspace': path ... matches denied pattern '**/.env'",)
```

## Audit log

Each record contains the call, the decision, a sequence number and `hash = SHA-256(prev_hash + record)`. `mcpguard audit verify` replays the chain and reports the first broken record. Honest limit: someone who can rewrite the *whole* file can recompute the chain — that's what `audit head` is for. Anchor the head hash in a commit, a ticket, anywhere the attacker can't rewrite, and the log becomes evidence.

## Scope — what this MVP is and isn't

MCPGuard v0.1 is a working policy engine, CLI, stdio proxy and audit chain with tests, built stdlib-only. It is **not** yet: an HTTP/SSE transport, an approval UI (decisions say `require_approval`; wiring the human is your host's job for now), a sandbox (it gates calls, it doesn't contain a tool that lies about what it did), or a substitute for least-privilege credentials on the tools themselves. Defense in depth: policy in front, scoped tokens behind.

## Development

```bash
pip install -e ".[dev]"
pytest -q
ruff check src tests
```

## License

MIT — see [LICENSE](LICENSE).
