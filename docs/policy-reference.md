# Policy reference

A policy is YAML (subset, see below) or JSON with the same shape.

| Key | Meaning |
|---|---|
| `version` | Schema version, currently `1`. |
| `name` | Human label, shown by `mcpguard check`. |
| `default` | Action when no rule matches the tool: `allow`, `deny` (default), `require_approval`. |
| `rules` | Non-empty list of rules. |

## Rule

| Key | Meaning |
|---|---|
| `id` | Unique rule id, named in every decision it produces. Auto-generated if omitted. |
| `tool` | Tool-name glob (`fnmatch`): `fs.read*`, `db.*`, `shell.exec`. |
| `action` | `allow`, `deny`, or `require_approval` (aliases: `ask`, `require-approval`). |
| `description` | Optional note for humans. |
| `constraints` | Optional; a failed constraint **denies** the call regardless of `action`. |

Precedence: among rules matching the tool name, the most restrictive action wins
(`deny` > `require_approval` > `allow`). Constraint failures are checked first and
deny immediately.

## Constraints

### `paths`
```yaml
paths:
  arg: path                 # argument holding the path (default "path")
  allow: ["/workspace/**"]  # if present, path must match one pattern
  deny: ["**/.env"]         # path must match none of these
```
Paths are normalized (`/workspace/../etc/passwd` → `/etc/passwd`) before matching,
so traversal spelling cannot escape an allowlist. `/workspace/**` matches the
directory and everything under it; `**/.env` matches at any depth including root.

### `command`
```yaml
command:
  arg: command              # default "command"
  deny_substrings: ["rm -rf", "sudo"]   # case-insensitive
  deny_regex: ["chmod\\s+777"]
```

### `arguments`
Per-argument checks: `required`, `equals`, `in`, `regex`, `max_length`, `min`, `max`.
```yaml
arguments:
  url: {required: true, regex: "^https://"}
  timeout: {max: 30}
```

### `rate_limit`
```yaml
rate_limit: {max: 5, window_seconds: 60}
```
Sliding window per rule + tool + agent, counted in-process. Calls beyond the
limit are denied. State resets on restart (MVP scope).

## YAML subset

The built-in parser supports nested mappings, lists, scalars, flow lists/maps
(`[a, b]`, `{max: 5}`), quotes and comments — enough for policies, with zero
dependencies. Anchors and multiline strings are not supported; use JSON if you
need them. Invalid policies fail at load with the offending rule named.
