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

Agent Hunter is the only detective, hunter-first tool in the set: it maps
behavior to MITRE ATLAS and OWASP ASI and emits SARIF for GitHub Code
Scanning, while running CPU-only on any telemetry source.
