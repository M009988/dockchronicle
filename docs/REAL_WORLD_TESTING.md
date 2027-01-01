# Real-World Testing — DockChronicle

## Principles

DockChronicle's normal test suite never creates, starts, stops, removes, or executes in Docker containers. The opt-in real-Docker suite is read-only except for one test that creates, starts, reads logs from, and removes a uniquely named temporary container; it never targets a user container.

## Local Docker integration

Set an explicit local Unix socket and enable the integration suite:

```bash
DOCKER_HOST=unix:///var/run/docker.sock \
DOCKCHRONICLE_REAL_DOCKER_INTEGRATION=1 \
npm run test:real-docker
```

The suite verifies:

- ping and daemon negotiation
- normalized server and API versions
- real container inventory
- bounded log retrieval from an existing running container, when one exists
- streaming logs through the follow path using a temporary `alpine:latest` container

Docker mutation side effects are limited to the streaming-log test: it creates a uniquely named/labeled temporary container, starts it, reads its logs, and removes it by ID. The other tests only inspect/list/read logs. No user container is created, started, stopped, removed, or executed. If `alpine:latest` is absent, the streaming test skips without pulling or mutating anything.

## Executed workspace proof

In this repository's workspace, the live suite was executed against Docker Engine
29.9.2-2 (API 1.56). All four tests passed: daemon ping/version negotiation, real
container inventory, bounded log retrieval from an existing container, streaming
logs through the follow path using a uniquely named temporary container (created,
read, and removed by ID), and an MCP STDIO `tools/list` plus
`get_runtime_overview` round trip. The temporary container is removed in a
`finally` block; if no running container existed for the read-only log test, that
assertion skipped without weakening the other coverage.

## Live CLI evidence

These commands perform read-only operations against the daemon:

```bash
node dist/cli.js overview
node dist/cli.js list --all
node dist/cli.js audit --all
node dist/cli.js topology --all
```

Record the JSON output and test each command against empty, running, stopped, unhealthy, and privileged container scenarios where available.

## MCP smoke test

Launch the STDIO server and verify `tools/list` and read-only calls from an MCP-capable client:

```bash
npm start
```

Confirm:

- `get_runtime_overview`
- `list_containers`
- `get_recent_events`
- `map_runtime_topology`
- `audit_runtime_security`

## Security proof checklist

- Unauthenticated remote TCP is rejected.
- Labels and event attributes do not disclose credential assignments.
- Health-check commands do not disclose embedded secrets.
- Share-safe outputs omit personal paths, network identifiers, and full container IDs; `privacy=internal`/`--internal` is explicit.
- Diagnostic bundles omit the absolute DB path, sanitize events/snapshots/topology, and include a review warning; stored local data remains full.
- Incident events are filtered to the canonical container ID.
- Log line and byte limits are respected.
- Real-Docker temp containers use unique names/labels and are removed by ID in `finally`; no user containers are targeted.
- No Docker mutation tool exists in the MCP or CLI surface.
- Redaction is pattern/structure-based and is not a complete de-identification guarantee; review exports before external distribution.
