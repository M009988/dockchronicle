# Architecture — DockChronicle

**Status:** Implemented (Layers 1-7 to the extent described)
**Owner:** Principal Architect  
**Layering:** Strictly layered; each layer depends only on the layers below it.

## 1. Design goals

- **Local-first:** Docker data never leaves the host. No cloud telemetry, no automatic uploads.
- **Read-oriented:** No container create/delete/start/stop/restart/exec, no image pull/push, no arbitrary Docker API passthrough.
- **Deterministic:** Every diagnostic finding cites evidence; confidence is categorical, never statistical.
- **Bounded:** All outputs are capped by lines and bytes.
- **Testable without Docker:** A `FakeDockerEngine` plus recorded fixtures let the full suite run CI-side with no Docker daemon.

## 2. Layered architecture

```
┌─────────────────────────────────────────────┐
│  Layer 7 — CLI (phase 4) / MCP adapter (6)  │  STDIO transport; thin orchestration
├─────────────────────────────────────────────┤
│  Layer 6 — MCP adapter                      │  tools/resources/prompts, Zod schemas
├─────────────────────────────────────────────┤
│  Layer 5 — Analysis engine                  │  rules, correlation, drift, topology (phase 3)
├─────────────────────────────────────────────┤
│  Layer 4 — Local storage (SQLite)           │  opt-in event journal, snapshots (phase 2)
├─────────────────────────────────────────────┤
│  Layer 3 — Collectors                       │  env, containers, logs, events, resources
├─────────────────────────────────────────────┤
│  Layer 2 — Normalized domain models         │  Zod schemas + TS types (evidence, findings)
├─────────────────────────────────────────────┤
│  Layer 1 — Docker Engine adapter            │  dockerode adapter + FakeDockerEngine
└─────────────────────────────────────────────┘
```

### Layer 1 — Docker Engine adapter

- `DockerEngine` interface: port the application depends on. Implementations: `DockerodeEngine` (real) and `FakeDockerEngine` (test double).
- Connects through a configured local endpoint: Unix socket (`/var/run/docker.sock` default) and Windows named pipes (`\\.\pipe\docker_engine`).
- Explicit TLS config supported where implemented; **never** an unauthenticated remote TCP endpoint.
- Negotiates API compatibility (server API version) rather than hardcoding one Docker API version.
- No `child_process` / shell invocation of the Docker CLI. No `docker exec`.
- All mutating operations are absent from the interface (read-oriented surface only).

### Layer 2 — Normalized domain models

Defined once with Zod v4 schemas (runtime validation) and derived TypeScript types:

- `DockerEnvironment` — daemon version, OS, arch, storage driver, logging driver, security options.
- `ContainerSummary` — id (truncated), names, image, state, status, created, ports, mounts.
- `ContainerInspection` — normalized inspect result; env values and secrets redacted; share-safe mode additionally redacts personal paths and network/container identifiers, while `privacy=internal` retains full local metadata.
- `DockerEvent` — type, action, actor, time, timeNano, attributes (allowlisted fields only).
- `ResourceSample` — cpu percent, memory usage/limit, timestamp.
- `RuntimeNode` / `RuntimeEdge` — typed relationship graph.
- `EnvironmentSnapshot` — normalized, allowlisted configuration snapshot.
- `EvidenceRecord` — id, source, timestamp, payload (redacted), retention tag.
- `DiagnosticFinding` — finding_id, rule_id, title, severity, confidence, explanation, observed_facts, evidence_ids, timestamps, affected_entities, alternative_possibilities, recommended_next_steps.
- `SecurityFinding` — rule, severity, evidence, explanation, remediation.
- `IncidentReport` — container, timeline, findings, evidence, summary.

### Layer 3 — Collectors

- Environment inventory (`/info`, `/version`).
- Container metadata (list + inspect).
- Bounded container logs (capped lines/bytes, redacted, ANSI-stripped, configurable idle timeout; multiplexed streams are demultiplexed).
- Docker event stream (bounded in-memory collection; optional SQLite journal in Layer 4).
- Resource sampling (`/stats`, one-shot CPU/memory).
- Network and volume relationships (inspect-based topology edges).
- Environment snapshots.

### Layer 4 — Local storage (SQLite)

- `better-sqlite3` 12.11.1 (Node.js 20.19+/22.12+/24+; Node 21 is excluded from the tested matrix due to a rolldown optional-binding install issue). Explicit opt-in recording. Configurable retention and size limits. Opt-in strict mode refuses and rolls back writes when pruning/compaction cannot satisfy `maxDbBytes`, and preserves the newest row per table otherwise.
- Persists only allowlisted, normalized event fields. No raw logs, no env values by default.
- Records a gap when a collection is incomplete (timeout/close/error). Reconnects after unexpected stream close/error with capped exponential backoff and a one-second replay overlap, deduplicating replayed events; exhaustion resolves the collection incomplete with reason `reconnect_exhausted` and a reconnect attempt count. `reconnect: false` preserves reject-on-error/incomplete-on-close behavior.
- Clear local data deletion method.

### Layer 5 — Analysis engine

Deterministic rules: restart loop, confirmed OOM, suspected memory pressure, health-check failure, repeated abnormal exits, image identity change before failure, unexpected config change, shared network/volume exposure, missing/excessive resource limits.

### Layer 6 — MCP adapter (STDIO)

- `McpServer` over `StdioServerTransport`. No network listener by default.
- Tools with Zod input schemas, structured output, clear error responses, read-only annotations.
- MCP outputs are share-safe by default; `privacy=internal` is an explicit local opt-in. `export_diagnostic_bundle` is always share-safe and includes a review warning. Recording status omits the absolute DB path.
- No arbitrary API proxy tool.

### Layer 7 — CLI (phase 4)

Reuses Layer 3/5/6 services. Commands: overview, incident, audit, topology, snapshot, diff, bundle, recording, delete-recorded. Output is share-safe by default; `--internal` opts into full local identifiers/paths. `bundle` and `diff` sanitize by default; `recording` omits the DB path.

## 3. Directory structure

```
src/
  docker/          DockerEngine interface, Dockerode adapter, FakeDockerEngine
  models/          Zod schemas + TS domain types
  collectors/      env, container, log, event, resource, topology, snapshot collectors
  storage/         SQLite journal
  analysis/        rules, correlation, topology, security auditor (phase 3)
  mcp/             MCP server, tool definitions, handlers, transport
  cli/             CLI commands (phase 4)
  config/          endpoint + security profile configuration
  util/            redaction, share-safe privacy/identifier/path sanitization
  __fixtures__/    recorded Docker API fixtures (Docker-free tests)
tests/
  unit/            domain rules, redaction, storage, schemas
  contract/        Docker API normalization (FakeDockerEngine vs fixtures)
  integration/     gated on explicit DOCKER_HOST; opt-in temp-container test with unique names/cleanup
```

## 4. Data flow (read path)

1. MCP tool call → validated by Zod input schema.
2. Handler → calls a collector via the `DockerEngine` interface.
3. Collector → Docker Engine API → raw Docker response.
4. Response → normalized into domain model → share-safe redaction/bounded → structured MCP result. `privacy=internal` preserves full local identifiers/paths but still redacts secrets.
5. Errors → structured MCP error (never raw daemon internals).

## 5. Security boundaries

- The MCP server is **not** a security boundary for the Docker daemon. A compromised MCP server with daemon socket access has full daemon authority (see docs/SECURITY_MODEL.md, docs/THREAT_MODEL.md).
- All tool inputs validated with Zod; no passthrough to shell or arbitrary filesystem.
- Logs, labels, image metadata treated as untrusted; ANSI stripped, credentials redacted, output bounded.
- Share-safe output additionally redacts personal home directories, sensitive path components, container identifiers, and network identifiers (IPs/MACs/gateways/aliases/endpoint IDs); full local data remains in the local database and is available only via explicit internal opt-in.
