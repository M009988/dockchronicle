# Product Requirements — DockChronicle

**Status:** Phase 0 foundation (approved)  
**Owner:** Principal Architect  
**License:** Apache-2.0

## 1. Mission statement

DockChronicle is a **local-first Docker Runtime Incident Intelligence MCP Server**. It reconstructs container incidents from historical Docker events, correlates evidence, detects configuration drift, maps runtime relationships, and produces explainable diagnostic reports — exposed through the Model Context Protocol (MCP) and a reusable CLI.

It is **not** a generic Docker CRUD wrapper. It deliberately exposes no container creation, deletion, start, stop, restart, exec, image pull/push, prune, or arbitrary Docker API forwarding tools.

**Positioning:** "Local-first Docker runtime incident intelligence and forensic observability for AI assistants."

## 2. Product principles (non-negotiable)

| #   | Principle                 | Requirement                                                                                                                                |
| --- | ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| P1  | Local-first               | All Docker data remains on the user's machine. No cloud telemetry, no automatic uploads.                                                   |
| P2  | Read-oriented only        | No destructive or mutating Docker operations are exposed through any tool.                                                                 |
| P3  | Deterministic diagnostics | Never invent root causes. Every finding cites evidence. Differentiate observed facts, rule-based inferences, and missing/unknown evidence. |
| P4  | Bounded outputs           | Never return unbounded logs, inspect payloads, or metrics. Cap lines and bytes everywhere.                                                 |
| P5  | Secure by design          | Docker daemon access is highly privileged. A read-only MCP tool is not a security boundary. Fail closed on invalid security config.        |
| P6  | Reusable core             | Useful without Claude. Core engine is reusable by a CLI and future integrations; MCP is one transport adapter.                             |
| P7  | Production quality        | Tests, docs, release automation, and contributor experience are first-class, not afterthoughts.                                            |

## 3. Scope — Phase 1 (MVP vertical slice)

The first usable release must satisfy these acceptance criteria:

1. Start as a local STDIO MCP server.
2. Connect to a configured Docker Engine endpoint.
3. Return a sanitized runtime overview.
4. List and inspect containers.
5. Return bounded, redacted logs.
6. Retrieve recent Docker events.
7. Sample container CPU and memory.
8. Map actual network and volume relationships.
9. Identify basic restart-loop and confirmed-OOM patterns using fixtures and actual API data where available.
10. Return structured evidence-backed findings.
11. Include a working fake-engine test suite (tests pass without Docker installed).
12. Include a clear README and threat model.
13. Have no destructive Docker tools.

Persistent SQLite recording, retention, snapshots, and the security auditor are now implemented (see docs/ROADMAP.md). Phase 1 (MVP vertical slice) scope reflects the current implementation status; partial items (reconnect handling, advanced correlation, MCP Apps/Skills, watch mode) remain tracked in the roadmap and must not be faked with stubs.

Local recording deletion (`delete_recorded_data`, CLI `delete-recorded --confirm`, journal `deleteAll`) deletes local recorded data only and is destructive/irreversible; it does not mutate Docker resources.

## 4. MCP tools (Phase 1 set)

Each tool has narrow typed arguments (Zod v4), an explicit description, predictable behavior, bounded output, and read-only annotations where applicable.

| Tool                             | Purpose                                                | Phase                            |
| -------------------------------- | ------------------------------------------------------ | -------------------------------- |
| `get_runtime_overview`           | Sanitized Docker daemon/environment summary            | 1                                |
| `list_containers`                | List containers with bounded, normalized summary       | 1                                |
| `inspect_container`              | Normalized container inspection (secrets/env redacted) | 1                                |
| `get_recent_events`              | Recent Docker events from the live stream (bounded)    | 1                                |
| `get_container_logs`             | Bounded, redacted container logs                       | 1                                |
| `sample_container_resources`     | CPU/memory sample for a container                      | 1                                |
| `map_runtime_topology`           | Container↔image/network/volume/compose/port graph      | 1 (basic relationships)          |
| `investigate_container_incident` | Evidence-backed incident reconstruction                | 1 (restart loop + confirmed OOM) |
| `audit_runtime_security`         | Runtime configuration security review                  | 3                                |
| `capture_environment_snapshot`   | Normalized configuration snapshot                      | 2                                |
| `compare_environment_snapshots`  | Drift diff between snapshots                           | 2                                |
| `export_diagnostic_bundle`       | Redacted diagnostic export                             | 2                                |

No tool forwards arbitrary Docker API requests. There is no `docker` proxy tool.

## 5. Output contract

Every `DiagnosticFinding` includes:

- `finding_id`, `rule_id`, `title`, `severity`, `confidence`, `explanation`
- `observed_facts`, `evidence_ids`, `timestamps`, `affected_entities`
- `alternative_possibilities` (where applicable)
- `recommended_next_steps`

Confidence uses deterministic categories (`confirmed`, `likely`, `possible`, `unknown`) — never fabricated statistical percentages.

Every finding must be traceable to an `EvidenceRecord` with an `evidence_id`.

## 6. Security requirements

- Docker daemon access may grant host-level control. This is disclosed in the local-direct access profile.
- No claim that mounting `docker.sock` read-only makes the Docker HTTP API read-only.
- Two distinguished access profiles: **local direct** (trusted local user, full daemon authority disclosed) and **hardened** (method/route allowlisting proxy or Docker authorization plugin; server connects to filtered endpoint).
- No arbitrary subprocess execution, no shell interpretation of user/container data, no arbitrary filesystem access from an LLM.
- Never expose raw environment-variable values. Redact common credential patterns in logs.
- Limit log bytes and lines. Sanitize ANSI/terminal control characters.
- Treat logs, labels, image metadata, and environment-derived content as untrusted data.
- Prompt-injection text in logs is never treated as instructions.
- No network listener by default. No unauthenticated TCP Docker access. Fail closed when security configuration is invalid.
- No secrets committed to the repository.

## 7. Out of scope (explicitly)

- Container create/delete/start/stop/restart/exec/prune.
- Image pull/push/build.
- Arbitrary Docker API passthrough proxy.
- CVE scanning, compliance certification, or real-time alerting/paging.
- Cloud sync or telemetry of any kind.

## 8. Success metrics (MVP)

- Server starts over STDIO and answers all Phase 1 tools against a real or fake Docker endpoint.
- Unit + contract tests run in CI without Docker installed (FakeDockerEngine + recorded fixtures).
- Integration tests are gated behind an explicit `DOCKER_HOST` and never run destructive commands.
- `npm test`, `npm run typecheck`, `npm run lint` all pass in CI.
- Zero high-severity findings in the threat model without a documented mitigation.
