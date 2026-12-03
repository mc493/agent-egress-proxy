# Contributing to agent-egress-proxy

Contributions that strengthen proxy isolation, add protocol edge-case tests, or improve documentation clarity are welcome.

## Development Setup

```bash
git clone https://github.com/mc493/mc493-agent-egress-proxy.git
cd mc493-agent-egress-proxy
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Verification Before Opening a Pull Request

Every pull request must pass the full test suite and linter with zero errors:

```bash
pytest
ruff check src tests
```

## Pull Request Guidelines

- Follow **Conventional Commits** (`feat(proxy): ...`, `fix(ssrf): ...`, `test(mitm): ...`, `docs(readme): ...`).
- Every bug fix or security hardening change must include a deterministic regression test in `tests/`.
- Keep runtime dependencies minimal (`httpx` and `cryptography` only) to preserve a small, auditable Trusted Computing Base.
- Use synthetic placeholder secrets and RFC 5737 / loopback test fixtures in all tests and examples.
