# Changelog

## Unreleased

- Raised the minimum supported Node.js to 22.14.0; `better-sqlite3` 13.2.0 crashes (SIGSEGV) on Node 22.12/22.13. Node 23 remains unsupported.
- Records a `recording_gaps` row instead of silently dropping events with oversized attributes.
- Demultiplexes Docker log streams on the stream/web path (previously only the Buffer path), accepts web `ReadableStream`s, bounds demux buffering, and flushes incomplete frames on close.
- Makes log/event stream idle timeouts configurable (`DOCKCHRONICLE_LOG_STREAM_TIMEOUT_MS`, `DOCKCHRONICLE_EVENT_STREAM_TIMEOUT_MS`) and uses them as engine defaults.
- Resolves existing bind-source symlinks before sensitive-path checks and retries VACUUM during storage-limit enforcement.
- Raises the event frame limit above the journal's 64 KiB attribute limit so journal-acceptable events are not dropped by framing.
- Adds opt-in strict storage limits (`DOCKCHRONICLE_STRICT_STORAGE_LIMIT=1`): prunes oldest snapshots/events in-write and refuses/rolls back writes when the retained rows cannot fit the database limit, preserving the newest row per table; non-strict mode reports `storage_limit_enforced=false` with a reason.
- Reconnects Docker event streams after unexpected close/error/open failures with capped exponential backoff (default 5 attempts, 250 ms base, 5 s max), replaying a one-second overlap and deduplicating it; exhaustion resolves incomplete with reason `reconnect_exhausted` and `reconnect_attempts`. `reconnect: false` preserves the previous reject-on-error/incomplete-on-close behavior.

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
