# Contributing

Welcome! Agent Hunter is open to contributors of all levels.

## Setup

```bash
git clone https://github.com/Subhan1794/agent-hunter.git
cd agent-hunter
pip install -e ".[dev]"
pre-commit install
```

## Testing

```bash
pytest
```

## Lint

```bash
ruff check src tests
mypy src
```

## PR Rules

- One feature per PR.
- Tests required for new behavior.
- Update `CHANGELOG.md`.
- Keep PRs small and focused.

## Good First Issues

Small, well-scoped issues are labelled `good first issue` when available —
they are approachable for first-time contributors.
