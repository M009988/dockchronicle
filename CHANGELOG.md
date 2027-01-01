# Changelog

## 0.1.3 - v0.1.3

- Updated CI and release workflows to Node.js 24 for verified native SQLite builds.
- Restored reliable release-test execution with better-sqlite3.

## 0.1.2 - v0.1.2

- Restored SQLite compatibility with Node.js 22.12+ CI runners.
- Switched the opt-in journal to `better-sqlite3`.

## 0.1.1 - v0.1.1

- Added normalized Docker bind, volume, tmpfs, and top-level mount metadata.
- Hardened container log streaming and Docker event collection limits.
- Added opt-in SQLite event, snapshot, and diagnostic bundle storage.
- Added container-specific incident evidence attribution and audit coverage reporting.
- Added bounded topology concurrency and normalized mount relationships.

## 0.1.0 - v0.1.0

Initial source release. This version is structurally ready for npm publication but has not been published to the npm registry yet.

- Added local-first Docker MCP and JSON CLI read paths.
- Added normalized container, log, event, resource, topology, and incident models.
- Added bounded and credential-redacted log output.
- Added restart-loop, OOM, health-check, abnormal-exit, and runtime security findings.
- Added Docker socket and remote TLS configuration validation.
- Added Docker-free unit tests and opt-in real-Docker/MCP integration tests.
- Added CI, security policy, contribution guide, and real-world testing evidence.
