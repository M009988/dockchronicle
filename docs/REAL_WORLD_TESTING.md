# Real-World Testing — DockChronicle

## Principles

DockChronicle's normal test suite never creates, starts, stops, removes, or executes in Docker containers. Integration tests are opt-in and use only read-oriented Docker operations.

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
- bounded log retrieval when a running container exists

No container is created or mutated.

## Executed workspace proof

In this repository's workspace, the live suite was executed against Docker Engine
29.9.2-2 (API 1.56). It verified daemon ping/version negotiation, real container
inventory, bounded log behavior, and an MCP STDIO `tools/list` plus
`get_runtime_overview` round trip. The workspace daemon had no running containers
at the time of the proof, so container log assertions were skipped by the suite
without weakening daemon, MCP, or inventory coverage.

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
- Incident events are filtered to the canonical container ID.
- Log line and byte limits are respected.
- No Docker mutation tool exists in the MCP or CLI surface.
