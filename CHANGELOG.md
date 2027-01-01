# Changelog

## Unreleased

- Broadened the supported Node.js range to 20.19+ (20.x), 22.12+ (22.x/23.x), and 24+; Node 21 is excluded because rolldown 1.6.0/vitest 5.1.2 cannot install its optional native binding on 21.7.3 via `npm ci`. Tested on 20.19.0, 22.12.0, 22.13.1, 22.14.0, 23.11.1, 24.14.1, and 26.15.1.
- Downgraded better-sqlite3 from 13.2.0 to 12.11.1 to remove the SIGSEGV on Node 22.12/22.13; 12.11.1 supports the Node 20–26 range and passes the full suite on the tested matrix.
- Records a `recording_gaps` row instead of silently dropping events with oversized attributes.
- Demultiplexes Docker log streams on the stream/web path (previously only the Buffer path), accepts web `ReadableStream`s, bounds demux buffering, and flushes incomplete frames on close.
- Makes log/event stream idle timeouts configurable (`DOCKCHRONICLE_LOG_STREAM_TIMEOUT_MS`, `DOCKCHRONICLE_EVENT_STREAM_TIMEOUT_MS`) and uses them as engine defaults.
- Resolves existing bind-source symlinks before sensitive-path checks and retries VACUUM during storage-limit enforcement.
- Raises the event frame limit above the journal's 64 KiB attribute limit so journal-acceptable events are not dropped by framing.
- Adds opt-in strict storage limits (`DOCKCHRONICLE_STRICT_STORAGE_LIMIT=1`): prunes oldest snapshots/events in-write and refuses/rolls back writes when the retained rows cannot fit the database limit, preserving the newest row per table; non-strict mode reports `storage_limit_enforced=false` with a reason.
- Reconnects Docker event streams after unexpected close/error/open failures with capped exponential backoff (default 5 attempts, 250 ms base, 5 s max), replaying a one-second overlap and deduplicating it; exhaustion resolves incomplete with reason `reconnect_exhausted` and `reconnect_attempts`. `reconnect: false` preserves the previous reject-on-error/incomplete-on-close behavior.
- Adds share-safe default output for MCP/CLI: secret-like labels/env keys, credential-like values, personal home directories, sensitive path components, container identifiers, and network identifiers (IPs/MACs/gateways/aliases/endpoint IDs) are redacted or shortened. Adds explicit `privacy=internal` / `--internal` opt-in for authorized local diagnostics; secret redaction remains enabled.
- `export_diagnostic_bundle` and CLI `bundle` are always sanitized: absolute DB paths are omitted, events/snapshots/topology are redacted, and an explicit review warning is included. Stored local snapshots/SQLite data retain full diagnostic data.
- `get_recording_status`/CLI `recording` omit the absolute SQLite path by default. Snapshot diffs are sanitized before sharing; internal diffs retain full data.
- Expands secret redaction for provider tokens, JWTs, PGP private keys, database URLs with userinfo, JSON credential keys, and additional secret-like env/label names.
- Synchronizes `server.json` with package version `0.1.4` and adds a release metadata consistency test; includes `server.json` in package files.
- Real-Docker integration test now uses uniquely named/labeled temporary containers and removes them by ID in `finally`; docs accurately describe the container creation/mutation side effects, prerequisites, opt-in gating, and cleanup.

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
