# Roadmap — DockChronicle

**Status:** Phase 0 foundation (approved)  
**Owner:** Principal Architect

## Phase 0 — Foundation (current)

- Repository inspection (LICENSE, README).
- Product requirements (docs/PRODUCT_REQUIREMENTS.md).
- Architecture (docs/ARCHITECTURE.md).
- Threat model (docs/THREAT_MODEL.md).
- Security model (docs/SECURITY_MODEL.md).
- Roadmap (this file) + decision log (docs/DECISIONS.md).
- Expanded README, SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, CHANGELOG.md.

**Exit criteria:** Docs reviewed; tech stack pinned; project scaffolding compiles; lint/typecheck pass (vacuously, no source yet).

## Phase 1 — Docker adapter, models, MCP server, basic inspection tools

- `DockerEngine` interface + `DockerodeEngine` adapter (Unix socket + Windows named pipe; API version negotiation; no child_process; no exec).
- Normalized domain models with Zod v4: `DockerEnvironment`, `ContainerSummary`, `ContainerInspection`, `DockerEvent`, `ResourceSample`, `EvidenceRecord`, `DiagnosticFinding`.
- `FakeDockerEngine` test double + recorded Docker API fixtures.
- MCP STDIO server (`@modelcontextprotocol/server` v2) over `StdioServerTransport`.
- Tools: `get_runtime_overview`, `list_containers`, `inspect_container`, `get_recent_events`, `get_container_logs`, `sample_container_resources`, `map_runtime_topology` (basic), `investigate_container_incident` (restart loop + confirmed OOM).
- Bounded, redacted log output; ANSI stripping; credential redaction.
- Unit + contract tests run without Docker. Optional integration tests gated on explicit `DOCKER_HOST`; read-only only.

**MVP acceptance criteria:** docs/PRODUCT_REQUIREMENTS.md section 8.

## Phase 2 — Opt-in SQLite event recording, retention, snapshots

- **Implemented:** `node:sqlite` local event journal; explicit opt-in recording.
- **Implemented:** allowlisted normalized event fields; no raw logs or env values.
- **Implemented:** configurable retention and database size limits.
- **Implemented:** `capture_environment_snapshot`, `compare_environment_snapshots`, `export_diagnostic_bundle`, `get_recording_status`, and `delete_recorded_data` tools.
- **Partial:** recording-gap reporting is implemented for bounded event collection; reconnect backoff remains future work.

## Phase 3 — Incident correlation, topology, security auditing

- Deterministic rules: restart loop, confirmed OOM, suspected memory pressure, health-check failure, repeated abnormal exits, image identity change before failure, unexpected config change, shared network/volume exposure, missing/excessive resource limits.
- `RuntimeNode`/`RuntimeEdge` typed graph (container↔image/network/volume/compose/port).
- `audit_runtime_security` tool (privileged, host net/PID/IPC, capabilities, socket mounts, user identity, resource limits, published ports, health checks).
- Evidence-backed `DiagnosticFinding` output contract.
- Topology and blast-radius analysis (relationship observed, not inferred).

## Phase 4 — CLI, npm packaging, MCPB

- CLI reusing Layer 3/5/6 services: overview, incident, audit, topology, snapshot, diff, watch.
- npm package; pinned versions; lockfile committed.
- MCPB for Claude Desktop local packaging.

## Phase 5 — Optional MCP Apps (incident timeline, topology graph)

- MCP Apps for visual incident timeline and topology graph (optional, future).

## Phase 6 — Optional MCP Skills and advanced integrations

- MCP Skills and advanced integrations (optional, future).

## Phase 7 — Release automation, documentation, contributor experience

- GitHub Actions: tests, typecheck, lint, dependency audit, security analysis, OpenSSF Scorecard.
- Dependabot. Reproducible release instructions. Example incident fixtures. Issue/PR templates.

## Tracking

Unimplemented requirements from later phases are documented here and in code as `TODO(NNNN): <phase>` tracking comments, never as fake stubs that claim to work.
