# DockChronicle

[![CI](https://github.com/M009988/dockchronicle/actions/workflows/ci.yml/badge.svg)](https://github.com/M009988/dockchronicle/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/M009988/dockchronicle)](LICENSE)

**Local-first Docker runtime incident intelligence, exposed through MCP and a JSON CLI.**

DockChronicle helps operators and MCP clients inspect containers, correlate runtime incidents, map topology, and audit security posture without mutating Docker resources.

> Read-only by design. No container start, stop, restart, remove, exec, pull, push, build, or arbitrary Docker API proxy.

## Implemented Features

Docker APIs expose large amounts of raw state, but incident response still requires normalization, redaction, evidence, and deterministic interpretation.

DockChronicle provides:

- **Runtime overview** — sanitized daemon, platform, storage, logging, and endpoint state
- **Container intelligence** — normalized inventory and secret-redacted inspection
- **Incident reconstruction** — restart loops, confirmed OOM, unhealthy checks, and abnormal exits
- **Runtime topology** — observed container, image, network, volume, Compose, port, and host relationships
- **Security review** — privileged mode, namespaces, capabilities, devices, mounts, confinement, resource limits, ports, and root identity
- **Bounded observability** — ANSI removal, credential redaction, line limits, byte limits, and event limits
- **Reusable core** — the same Docker engine and collectors power MCP and CLI surfaces

## Planned Features

Persistent event history, SQLite retention, configuration snapshots/drift comparison, diagnostic bundle export, the full security auditor, advanced incident correlation, watch mode, and MCP Apps are roadmap work and are not currently implemented. See [the roadmap](docs/ROADMAP.md).

## Quick start

Requires Node.js 22.12 or newer.

```bash
git clone https://github.com/M009988/dockchronicle.git
cd dockchronicle
npm install
npm run build
npm link
dockchronicle --help
```

After `npm link`, run DockChronicle against the local Docker socket:

```bash
dockchronicle overview
dockchronicle list --all
dockchronicle logs api --tail 100 --max-lines 200
dockchronicle incident api
dockchronicle topology --all
dockchronicle audit --all
```

All CLI output is JSON.

Until the package is first published to npm, do not use `npm install -g dockchronicle` or `npx dockchronicle`; both currently require a published registry package. The repository release workflow publishes the package after a GitHub Release is published and `NPM_TOKEN` is configured.

## MCP

Start the STDIO server:

```bash
npm start
```

Configure an MCP client to launch `npx dockchronicle` or `node dist/mcp/server.js`.

See [MCP setup examples](docs/MCP_SETUP.md) for VS Code and Claude Desktop.

### Tools

| Tool | Purpose |
| --- | --- |
| `get_runtime_overview` | Sanitized Docker environment summary |
| `list_containers` | Normalized container inventory |
| `inspect_container` | Secret-redacted container inspection |
| `get_recent_events` | Bounded Docker event stream |
| `get_container_logs` | Bounded, redacted container logs |
| `sample_container_resources` | One-shot CPU, memory, network, PID, and block-I/O sample |
| `map_runtime_topology` | Observed runtime relationship graph |
| `investigate_container_incident` | Evidence-backed incident report |
| `audit_runtime_security` | Runtime configuration security review |

Every tool is explicitly read-only and requires no shell command.

## Configuration

Default endpoint: `/var/run/docker.sock`

| Variable | Default | Purpose |
| --- | --- | --- |
| `DOCKER_HOST` | local Unix socket | Local Unix socket, named pipe, or explicit TLS endpoint |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | Explicit Unix socket path |
| `DOCKER_NAMED_PIPE` | unset | Windows Docker named pipe |
| `DOCKER_CERT_PATH` | unset | Directory containing `ca.pem`, `cert.pem`, and `key.pem` |
| `DOCKER_TLS_VERIFY=1` | unset | Enables Docker TLS file settings |
| `DOCKCHRONICLE_SECURITY_PROFILE` | `local-direct` | `local-direct` or `hardened` |
| `DOCKCHRONICLE_FILTERED_DOCKER_SOCKET` | unset | Required in hardened mode; points to a read-only filtered Docker proxy |
| `DOCKCHRONICLE_REQUEST_TIMEOUT_MS` | `10000` | Positive Docker request timeout |
| `DOCKCHRONICLE_MAX_LOG_LINES` | `200` | Maximum returned log lines |
| `DOCKCHRONICLE_MAX_LOG_BYTES` | `65536` | Maximum returned log bytes |
| `DOCKCHRONICLE_MAX_EVENT_LINES` | `200` | Maximum returned events |

Unauthenticated remote TCP access is rejected.

Docker socket access is highly privileged and is not made safe merely by mounting it read-only. See [Security Model](docs/SECURITY_MODEL.md) and [Threat Model](docs/THREAT_MODEL.md).

## Development

```bash
npm install
npm test
npm run typecheck
npm run lint
npm run format
npm run build
```

Live Docker and MCP verification is opt-in:

```bash
DOCKER_HOST=unix:///var/run/docker.sock \
DOCKCHRONICLE_REAL_DOCKER_INTEGRATION=1 \
npm run test:real-docker
```

See [Real-World Testing](docs/REAL_WORLD_TESTING.md) and [Release Guide](docs/RELEASE.md).

## Architecture

```text
MCP / CLI
    ↓
Collectors and deterministic analysis
    ↓
Normalized Zod models
    ↓
Read-only Docker engine
    ↓
Dockerode / Docker daemon
```

See [Architecture](docs/ARCHITECTURE.md), [Product Requirements](docs/PRODUCT_REQUIREMENTS.md), [Decisions](docs/DECISIONS.md), and [Roadmap](docs/ROADMAP.md).

## Security

- Credentials, Docker auth JSON, health-check commands, labels, and event attributes are redacted.
- Logs strip ANSI and terminal control sequences.
- All output has explicit bounds.
- Diagnostic findings cite evidence and use categorical confidence.
- Docker daemon access is disclosed, not falsely presented as a security boundary.

See [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

Licensed under [Apache-2.0](LICENSE).
