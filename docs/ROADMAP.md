# Roadmap — DockChronicle

**Status:** Documentation hardening pass
**Owner:** Principal Architect

## Status legend

Status values: **Implemented**, **Partial**, **Planned**.

## Status table

| Area                                                                                    | Status                | Notes / evidence                                                                                                                                                                                                                                                                                |
| --------------------------------------------------------------------------------------- | --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Read-only Docker adapter + MCP/CLI                                                      | Implemented           | `DockerEngine` interface, `DockerodeEngine`, `FakeDockerEngine`; MCP STDIO server; CLI commands.                                                                                                                                                                                                |
| Normalized models / redaction / bounds                                                  | Implemented           | Zod v4 models; redacted env/logs; bounded outputs.                                                                                                                                                                                                                                              |
| Opt-in SQLite events / snapshots / gaps                                                 | Implemented           | `better-sqlite3`; opt-in recording; snapshots; gap recording.                                                                                                                                                                                                                                   |
| Retention + DB size limits (WAL/checkpoint/deletion)                                    | Implemented           | Configurable retention and size limits; WAL-inclusive accounting; checkpoint/compaction; honest unenforced reporting; opt-in strict refusal/rollback with newest-row retention.                                                                                                                 |
| Event stream framing / limits / completeness                                            | Implemented           | Framed event collection; bounded buffers; completeness tracking; automatic reconnect/backoff with replay-overlap deduplication; exhaustion resolves incomplete (`reconnect_exhausted`).                                                                                                         |
| Log stream bounds / redaction / memory safety                                           | Implemented           | Line/byte caps; redaction; ANSI stripping; bounded memory.                                                                                                                                                                                                                                      |
| Security audit (namespaces, capabilities, mounts, sockets, paths, ports, users, limits) | Implemented           | `audit_runtime_security` tool.                                                                                                                                                                                                                                                                  |
| Topology                                                                                | Implemented           | `map_runtime_topology`; `RuntimeNode`/`RuntimeEdge` graph.                                                                                                                                                                                                                                      |
| Incident rules                                                                          | Implemented (partial) | Restart loop + confirmed OOM confirmed; other rules may be partial — verify per rule.                                                                                                                                                                                                           |
| Packaging / CI / release                                                                | Implemented           | npm packaging; GitHub Actions; MCPB packaging.                                                                                                                                                                                                                                                  |
| Node 22.14 / 24 support                                                                 | Implemented           | `better-sqlite3` verified on Node 22.14 and 24; 22.12/22.13 crash and are unsupported.                                                                                                                                                                                                          |
| Automatic reconnect / backoff after stream loss                                         | Implemented           | Reconnects after close/error/open failure with capped exponential backoff (default 5 attempts, 250 ms base, 5 s max); replays a 1 s overlap and deduplicates; exhaustion resolves incomplete with `reconnect_exhausted` and `reconnect_attempts`. `reconnect: false` preserves reject-on-error. |
| MCP Apps                                                                                | Planned               | Optional, not implemented.                                                                                                                                                                                                                                                                      |
| MCP Skills                                                                              | Planned               | Optional, not implemented.                                                                                                                                                                                                                                                                      |
| Watch mode                                                                              | Partial / Planned     | CLI `watch` may be partial; verify.                                                                                                                                                                                                                                                             |
| Advanced correlation                                                                    | Partial / Planned     | Basic correlation implemented; advanced correlation pending.                                                                                                                                                                                                                                    |
| CVE scanning                                                                            | Planned               | Out of scope.                                                                                                                                                                                                                                                                                   |
| Real-time alerting                                                                      | Planned               | Out of scope.                                                                                                                                                                                                                                                                                   |

## Destructive local deletion clarification

`delete_recorded_data` (MCP tool, requires `confirm`), CLI `delete-recorded --confirm`, and the journal `deleteAll` path **delete local recorded data only** (events, snapshots, gaps). This operation is **destructive and irreversible** for that local data. It does **not** mutate Docker resources. All Docker resource operations remain read-only; DockChronicle exposes no Docker create/start/stop/restart/remove/exec/pull/push/build/prune or arbitrary API proxy.

## Phase status (historical phases, current reality)

- Phase 1 (Docker adapter, models, MCP/CLI, inspection tools): **Implemented.**
- Phase 2 (opt-in SQLite recording, retention, snapshots): **Implemented** (better-sqlite3, not `node:sqlite`).
- Phase 3 (incident rules, topology, security audit): **Implemented** (to the extent described; verify individual rules).
- Phase 4 (CLI, packaging, MCPB): **Implemented.**
- Phase 5 (MCP Apps): **Planned.**
- Phase 6 (MCP Skills, advanced integrations): **Planned.**
- Phase 7 (release automation, docs, contributor experience): **Implemented / Partial.**

## Tracking

Unimplemented requirements are tracked here and in code as `TODO(NNNN): <phase>` comments, never as fake stubs.
