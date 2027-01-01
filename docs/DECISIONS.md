# Decision Log — DockChronicle

**Status:** Phase 0 foundation (approved)  
**Owner:** Principal Architect

## D-001 — Language and runtime

**Decision:** TypeScript (strict mode) on Node.js LTS (current v24).

**Rationale:** The MCP ecosystem's reference server implementation is TypeScript/Node. Strict TS catches domain-model errors at compile time. Node is broadly available and has a mature Docker client (dockerode).

**Rejected:** Python, Go, Rust — would diverge from the official MCP TypeScript server package and increase maintenance surface.

## D-002 — MCP package

**Decision:** `@modelcontextprotocol/server` v2 (current stable 2.6.0) over STDIO (`StdioServerTransport`).

**Rationale:** The task explicitly requires the current stable v2 official MCP TypeScript server package and prohibits the old monolithic `@modelcontextprotocol/sdk` v1. STDIO is the default local transport and opens no network listener.

**Rejected:** `@modelcontextprotocol/sdk` v1 (deprecated monolith), SSE/HTTP transports (network listener, out of scope for Phase 1).

## D-003 — Validation

**Decision:** Zod v4 (current 4.6.7) for all MCP tool input schemas and domain-model validation.

**Rationale:** Zod v4 is the current stable major, provides static TS inference + runtime validation, and is widely used with MCP servers.

**Rejected:** Joi, Yup, manual validation — less idiomatic in the TS/MCP ecosystem; no static inference.

## D-004 — Docker client

**Decision:** `dockerode` (current 5.0.1) as the Node-compatible Docker client, wrapped by a `DockerEngine` interface.

**Rationale:** dockerode is maintained, Node-native, supports Unix sockets and Windows named pipes, and exposes the Docker Engine API without shelling out to the Docker CLI.

**Rejected:** `child_process` + Docker CLI (violates read-oriented/no-CLI requirement), raw `http` + manual typing (too much bespoke surface).

## D-005 — Local storage

**Decision:** `better-sqlite3` for the opt-in SQLite event journal (Phase 2).

**Rationale:** The synchronous API supports the tested Node 20.19+/22.12+/24+ CI matrix and keeps persistence local and opt-in. Its native install is verified in CI and the production Docker build. better-sqlite3 13.2.0 crashes (SIGSEGV) on Node 22.12/22.13, so 12.11.1 is pinned; it supports the Node 20–26 range. Node 21 is excluded from the matrix because rolldown 1.6.0/vitest 5.1.2 cannot install its optional wasm binding on 21.7.3 via `npm ci`.

**Rejected:** `node:sqlite` (flagged on 22.12 and unavailable on 20.x, so availability was not reliable across the tested range), `sql.js` (WASM and larger bundle), Postgres/MySQL (violates local-first/single-host simplicity).

## D-006 — Testing

**Decision:** Vitest (current 5.1.2) for unit and contract tests; `FakeDockerEngine` + recorded fixtures for Docker-free CI; optional integration tests gated on explicit `DOCKER_HOST`.

**Rationale:** Vitest is fast, TypeScript-native, and the modern standard for Node TS projects. Docker-free tests ensure CI runs everywhere.

**Rejected:** Jest (slower, heavier config), mocha (less TS-native), running docker commands in CI tests (violates read-only + codespace constraints).

## D-007 — Lint and formatting

**Decision:** ESLint + Prettier, enforced in CI.

**Rationale:** Standard TS/Node toolchain; Prettier removes formatting bikeshedding.

**Rejected:** Deno fmt, dprint — add another toolchain for marginal gain.

## D-008 — Distribution

**Decision:** npm for distribution; lockfile (`package-lock.json`) committed; MCPB for Claude Desktop local packaging (Phase 4).

**Rationale:** npm is the Node default; committed lockfile gives reproducible installs; MCPB is the official Claude Desktop packaging tool.

**Rejected:** Yarn/pnpm — add a lockfile format the project doesn't need.

## D-009 — License

**Decision:** Apache-2.0 (already present in repository).

**Rationale:** OSI-approved, permissive, with explicit patent grant; appropriate for infrastructure tooling.

## D-010 — No destructive tools (standing decision)

**Decision:** No container create/delete/start/stop/restart/exec/prune, no image pull/push/build, no arbitrary Docker API proxy tool — in any phase.

**Rationale:** Product principle P2 (read-oriented) and security requirement that a read-only MCP tool is not a security boundary. Mutating the environment through an assistant workflow expands the blast radius of prompt injection and operator error.

## D-011 — Internal vs share-safe diagnostics

**Decision:** MCP/CLI outputs are share-safe by default, with an explicit `privacy=internal` / `--internal` opt-in for authorized local users. Exports always sanitize. Secret redaction is never disabled by the internal mode.

**Rationale:** Internal analysis needs full container/network identifiers and host paths to assess risk; shared output needs privacy boundaries for personal paths and unnecessary infrastructure identifiers. A single unconditional redaction mode either destroys diagnostic value or leaks data by default. Pattern/structure-based redaction is explicitly limited, and bundles retain a review warning.

**Rejected:** Always-redact-all (destructive over-redaction), always-raw (default disclosure), and silent per-tool behavior differences.

## Open decisions (to be resolved in later phases)

- D-201 (Phase 2): exact SQLite schema and retention defaults.
- D-202 (Phase 2): allowlisted event field list.
- D-301 (Phase 3): confidence category definitions and severity scale.
- D-302 (Phase 3): security auditor rule set and remediation text.
- D-401 (Phase 4): CLI command flags and output format.
