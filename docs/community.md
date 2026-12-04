# Community

Agent Hunter gets better when people share what they catch. This page explains how to share your detection rules and adapters, and where to ask for help.

## Show and Tell

Built a custom detection rule, a new adapter, or a policy that caught something real? Share it in **Show and Tell** so others can use it.

**Where:** open a [GitHub Discussion](https://github.com/Subhan1794/agent-hunter/discussions) (category "Show and Tell") or, if it is a concrete code contribution, open a pull request — see [CONTRIBUTING.md](../CONTRIBUTING.md).

**Format for a shared rule or adapter** (copy-paste this template into your post):

```markdown
### Rule / adapter name
<short name, e.g. "slack-exfiltration-rule">

### Detector
<which detector it extends or uses, e.g. exfiltration / tool_misuse / a new detector>

### What it catches
<one or two sentences: the attack or misbehavior>

### Example trace
<the smallest trace that triggers it, as JSONL — 2-5 events is enough>

### Expected alert
<detector, severity, ATLAS/OWASP mapping, and the alert message>

### How to use it
<config snippet, CLI flags, or install steps>
```

**What makes a good submission:** a minimal example trace (not a 10,000-line log), the exact alert it produces, and any config needed to reproduce it. If your rule needs a new tool taxonomy entry, say which tools it classifies as read-like or send-like.

## Asking for help

- **Bugs and feature requests:** open a [GitHub issue](https://github.com/Subhan1794/agent-hunter/issues) with the version (`agent-hunter version`), the command you ran, and the smallest trace that reproduces the problem.
- **Questions and ideas:** use [GitHub Discussions](https://github.com/Subhan1794/agent-hunter/discussions).
- **First contribution:** look for issues labelled [`good first issue`](https://github.com/Subhan1794/agent-hunter/labels/good%20first%20issue) — they are small, well-scoped, and have acceptance criteria in the body.

## Code of Conduct

Be kind and constructive. See [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md).
