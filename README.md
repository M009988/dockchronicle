# DockChronicle

Local-first Docker runtime incident intelligence for humans and AI assistants.

DockChronicle exposes a narrow, read-only MCP interface and JSON CLI for:

- sanitized runtime overview
- container inventory and inspection
- bounded, ANSI-stripped, credential-redacted logs
- recent Docker events
- one-shot CPU and memory samples
- observed container, image, network, volume, Compose, and port topology
- evidence-backed restart-loop and confirmed-OOM incident findings

DockChronicle never creates, starts, stops, restarts, removes, execs into, pulls, pushes, or builds Docker resources. It does not proxy arbitrary Docker API calls.

## Install

Requires Node.js 22.12 or newer.

```bash
npm install -g dockchronicle
dockchronicle --help
```

For development:

```bash
npm install
npm run build
npm start
```

## MCP use

Start the STDIO server:

```bash
npm start
```

Configure an MCP client to launch `npx dockchronicle` or `node dist/mcp/server.js`.
See [MCP setup examples](docs/MCP_SETUP.md) for VS Code and Claude Desktop.

Available tools:

| Tool | Purpose |
| --- | --- |
| `get_runtime_overview` | Sanitized Docker environment and endpoint summary |
| `list_containers` | Normalized container inventory |
| `inspect_container` | Redacted normalized container inspection |
| `get_recent_events` | Bounded Docker event stream |
| `get_container_logs` | Bounded, redacted container logs |
| `sample_container_resources` | One-shot CPU/memory sample |
| `map_runtime_topology` | Observed runtime relationship graph |
| `investigate_container_incident` | Deterministic, evidence-backed incident report |
| `audit_runtime_security` | Runtime configuration security review |

Every tool is explicitly annotated as read-only and requires no shell commands.

## CLI use

```bash
dockchronicle overview
dockchronicle list --all
dockchronicle logs api --tail 100 --max-lines 200
dockchronicle incident api
dockchronicle topology --all
dockchronicle audit --all
```

All CLI output is JSON and suitable for scripts, CI jobs, and terminal tooling.

## Configuration

By default, DockChronicle uses `/var/run/docker.sock`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `DOCKER_HOST` | local Unix socket | Local Unix socket or named pipe |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | Explicit Unix socket path |
| `DOCKER_NAMED_PIPE` | unset | Windows Docker named pipe |
| `DOCKER_CERT_PATH` | unset | Directory containing `ca.pem`, `cert.pem`, `key.pem` |
| `DOCKER_TLS_VERIFY=1` | unset | Enables TLS file settings |
| `DOCKCHRONICLE_SECURITY_PROFILE` | `local-direct` | `local-direct` or `hardened` |
| `DOCKCHRONICLE_FILTERED_DOCKER_SOCKET` | unset | Required in hardened mode; Unix socket to a read-only filtered Docker proxy |
| `DOCKCHRONICLE_REQUEST_TIMEOUT_MS` | `10000` | Positive Docker request timeout |
| `DOCKCHRONICLE_MAX_LOG_LINES` | `200` | Positive log line bound |
| `DOCKCHRONICLE_MAX_LOG_BYTES` | `65536` | Positive log byte bound |
| `DOCKCHRONICLE_MAX_EVENT_LINES` | `200` | Positive event result bound |

Unauthenticated remote TCP Docker access is rejected. Docker socket access itself is highly privileged; see [the security model](docs/SECURITY_MODEL.md) and [threat model](docs/THREAT_MODEL.md).

## Development

```bash
npm test
npm run typecheck
npm run lint
npm run build
npm run format
```

The test suite uses a deterministic `FakeDockerEngine` and no Docker daemon. No tests start, stop, remove, create, or execute in containers.

## Architecture

DockChronicle is strictly layered:

1. Docker engine adapter
2. normalized Zod models
3. bounded collectors
4. opt-in storage (later phase)
5. deterministic analysis
6. MCP and CLI adapters

See [architecture](docs/ARCHITECTURE.md), [product requirements](docs/PRODUCT_REQUIREMENTS.md), and [roadmap](docs/ROADMAP.md).

## Security and trust

- Credentials and secret environment names are redacted.
- Logs strip ANSI/terminal control sequences.
- All log, event, and resource output is bounded.
- Logs, labels, and image metadata are untrusted data.
- Deterministic findings cite evidence IDs and distinguish confirmed, likely, possible, and unknown confidence.
- Docker daemon access is disclosed, not falsely treated as a read-only security boundary.

## License

Apache-2.0
