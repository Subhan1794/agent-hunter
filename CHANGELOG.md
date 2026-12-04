# Changelog

All notable changes to Agent Hunter are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2026-12-04

### Added

- Initial release: behavioral baselining (3-gram tool sequences + IsolationForest).
- Detectors: goal hijack (ASI01), tool misuse (ASI02), memory poisoning (ASI06),
  MCP rug pull, plan drift.
- Adapters: JSONL, LiteLLM, OpenTelemetry, MCP proxy.
- MITRE ATLAS + OWASP ASI mapping (AML.T0086, AML.T0051, AML.T0099, AML.T0080,
  AML.T0019, AML.T0000).
- SARIF 2.1.0, JSON and Rich console reporting.
- Typer CLI: `baseline train`, `hunt`, `validate`, `version`.
- Sentinel policy engine (block + SOC notify on critical ATLAS hits).
- Dockerfile + docker-compose.
