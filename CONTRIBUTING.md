# Contributing

Thanks for looking. MCPGuard is small on purpose: stdlib-only Python, fail-closed
semantics, every decision explainable.

- Setup: `pip install -e ".[dev]"`, then `pytest -q` and `ruff check src tests`.
- New constraint types and transports are welcome; each should come with tests,
  including at least one adversarial case (the call that *should* be blocked).
- Policy semantics changes (precedence, defaults) need an issue first — silently
  weakening a firewall is the one unforgivable bug here.
- Keep the zero-dependency rule for the core package.
