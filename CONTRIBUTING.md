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
they are approachable for first-time contributors. Browse them here:
[issues labelled `good first issue`](https://github.com/Subhan1794/agent-hunter/labels/good%20first%20issue).

New here? Start with the [tutorial](docs/tutorials/detecting-goal-hijack.md),
then pick a `good first issue` — each one lists its acceptance criteria in the
body, so you know exactly when it is done.
