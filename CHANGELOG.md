# Changelog

## 0.1.0 — unreleased
- Policy engine: allow / deny / require-approval, most-restrictive-wins, fail-closed default.
- Constraints: path allow/deny lists with traversal normalization, command
  substring/regex denylists, per-argument checks, sliding-window rate limits.
- Hash-chained JSONL audit log with `verify` and `head`.
- CLI: `check`, `eval` (scriptable exit codes), `audit`, `demo`, stdio `proxy`.
- YAML (built-in subset parser) and JSON policies; zero runtime dependencies.
