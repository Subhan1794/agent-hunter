# Comparison

| Capability | Agent Hunter | ai-security-gateway | Shirudo | OntoLogX |
| --- | :---: | :---: | :---: | :---: |
| Behavioral hunting | ✅ | ❌ (preventative) | ❌ | ✅ |
| ATLAS mapping | ✅ | Partial | ❌ | ❌ |
| OWASP ASI mapping | ✅ | ❌ | ❌ | ❌ |
| LiteLLM adapter | ✅ | ✅ | ❌ | ❌ |
| CPU-only | ✅ | ✅ | ✅ | ✅ |
| Open source | ✅ | ✅ | ✅ | ✅ |
| SARIF output | ✅ | ❌ | ❌ | ❌ |
| Hunter-first | ✅ | ❌ | ❌ | ❌ |

> **Note:** competitor capabilities are based on each project's public
> documentation as of December 2026 and may have changed; verify against
> the projects themselves before relying on this comparison.

Agent Hunter is a detective, hunter-first tool: it maps behavior to MITRE
ATLAS and OWASP ASI and emits SARIF for GitHub Code Scanning, while running
CPU-only on any telemetry source.
