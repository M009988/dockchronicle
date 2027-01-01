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

## Implemented Persistence

Persistent event history and configuration snapshots are opt-in through `DOCKCHRONICLE_RECORD_EVENTS=1`. Recording stores allowlisted event fields and normalized snapshots only; it does not store raw logs or environment values.

## Planned Features

Advanced incident correlation, long-term watch mode, and MCP Apps remain roadmap work. See [the roadmap](docs/ROADMAP.md).

## Quick start

Requires Node.js 20.19 (>=20.19.0 <21), 22.12 (>=22.12.0), or 24+; Node 21 is excluded. Tested on 20.19.0, 22.12.0, 22.13.1, 22.14.0, 23.11.1, 24.14.1, and 26.15.1. better-sqlite3 12.11.1 is used; 13.2.0 crashes (SIGSEGV) on 22.12/22.13.

```bash
git clone https://github.com/M009988/dockchronicle.git
cd dockchronicle
npm install
npm run build
npm link
dockchronicle-cli --help
```

After `npm link`, run DockChronicle against the local Docker socket:

```bash
dockchronicle-cli overview
dockchronicle-cli list --all
dockchronicle-cli logs api --tail 100 --max-lines 200
dockchronicle-cli incident api
dockchronicle-cli topology --all
dockchronicle-cli audit --all
DOCKCHRONICLE_RECORD_EVENTS=1 dockchronicle-cli snapshot
dockchronicle-cli diff <base-snapshot-id> <comparison-snapshot-id>
dockchronicle-cli bundle --limit 200
dockchronicle-cli recording
dockchronicle-cli delete-recorded --confirm
```

All CLI output is JSON.

<details>
<summary><code>dockchronicle-cli incident checkout-api</code></summary>

```json
{
  "container_id": "a1b2c3d4e5f6",
  "container_name": "checkout-api",
  "title": "Incident investigation: a1b2c3d4e5f6",
  "summary": "1 finding(s) detected.",
  "generated_at": "2027-01-01T12:00:00.000Z",
  "findings": [
    {
      "finding_id": "3a7d8c5b-4b44-4d32-9ca1-4e5c6e5f8a11",
      "rule_id": "confirmed-oom",
      "title": "Confirmed OOM termination",
      "severity": "high",
      "confidence": "confirmed",
      "explanation": "Container state reports OOMKilled=true and the event stream contains an OOM-related termination event.",
      "observed_facts": [
        "Container state reports OOMKilled=true.",
        "Container exited with code 137 (SIGKILL).",
        "Docker event stream contains 1 OOM-related event(s) for this container."
      ],
      "evidence_ids": [
        "a4b7e8d2-5bd8-4a33-a9eb-6eb0fc0eea02",
        "b52cc2db-9f3f-4c60-a05e-77f1a9c21b18"
      ],
      "timestamps": {
        "observed_at": "2027-01-01T12:00:00.000Z"
      },
      "affected_entities": [
        {
          "type": "container",
          "id": "a1b2c3d4e5f6",
          "name": "checkout-api"
        }
      ],
      "alternative_possibilities": [],
      "recommended_next_steps": [
        "Inspect container logs for out-of-memory messages immediately before termination.",
        "Review host and container memory limits.",
        "Check for recent image or configuration changes that increased memory use."
      ]
    }
  ],
  "evidence": [
    {
      "evidence_id": "a4b7e8d2-5bd8-4a33-a9eb-6eb0fc0eea02",
      "source": "docker:container:inspect:a1b2c3d4e5f6",
      "timestamp": "2027-01-01T12:00:00.000Z",
      "payload": {
        "state": {
          "status": "exited",
          "running": false,
          "paused": false,
          "restarting": false,
          "oom_killed": true,
          "exit_code": 137
        },
        "restart_count": 4
      }
    },
    {
      "evidence_id": "b52cc2db-9f3f-4c60-a05e-77f1a9c21b18",
      "source": "docker:events:a1b2c3d4e5f6",
      "timestamp": "2027-01-01T12:00:00.000Z",
      "payload": {
        "event_count": 1
      }
    }
  ]
}
```

</details>

<details>
<summary><code>dockchronicle-cli audit --all</code></summary>

```json
{
  "containers_scanned": 2,
  "count": 4,
  "findings": [
    {
      "rule": "docker-socket-mount",
      "severity": "critical",
      "evidence": "checkout-api: HostConfig.Binds includes /var/run/docker.sock",
      "explanation": "A mounted Docker socket grants effective Docker daemon control.",
      "remediation": "Remove the Docker socket mount. Use a purpose-built read-only proxy or authorization plugin."
    },
    {
      "rule": "seccomp-unconfined",
      "severity": "critical",
      "evidence": "checkout-api: HostConfig.SecurityOpt=seccomp=unconfined",
      "explanation": "The container has no seccomp syscall filtering.",
      "remediation": "Use the default or a constrained seccomp profile."
    },
    {
      "rule": "missing-memory-limit",
      "severity": "medium",
      "evidence": "worker: HostConfig.Memory is unset or zero",
      "explanation": "The container can consume unbounded memory relative to its host or cgroup.",
      "remediation": "Set a memory limit appropriate for the workload."
    },
    {
      "rule": "loopback-published-ports",
      "severity": "low",
      "evidence": "worker: 1 loopback-only port binding(s) are published",
      "explanation": "Loopback-only bindings reduce exposure but still allow host-local access.",
      "remediation": "Prefer no published port where possible or use a local reverse proxy."
    }
  ]
}
```

</details>

Until the package is first published to npm, do not use `npm install -g dockchronicle` or `npx dockchronicle`; both currently require a published registry package. The repository release workflow publishes the package after a GitHub Release is published and `NPM_TOKEN` is configured.

## MCP

Start the STDIO server:

```bash
npm start
```

Configure an MCP client to launch `npx dockchronicle` or `node dist/mcp/server.js`.

See [MCP setup examples](docs/MCP_SETUP.md) for VS Code and Claude Desktop.

### Claude Desktop

Add this entry to `claude_desktop_config.json`. Replace the source path with the absolute checkout path on your machine:

```json
{
  "mcpServers": {
    "dockchronicle": {
      "command": "node",
      "args": ["/absolute/path/to/dockchronicle/dist/mcp/server.js"],
      "env": {
        "DOCKER_HOST": "unix:///var/run/docker.sock",
        "DOCKCHRONICLE_SECURITY_PROFILE": "local-direct"
      }
    }
  }
}
```

### VS Code

Add this entry to `.vscode/mcp.json`:

```json
{
  "servers": {
    "dockchronicle": {
      "type": "stdio",
      "command": "node",
      "args": ["${workspaceFolder}/dist/mcp/server.js"],
      "env": {
        "DOCKER_HOST": "unix:///var/run/docker.sock",
        "DOCKCHRONICLE_SECURITY_PROFILE": "local-direct"
      }
    }
  }
}
```

After editing either configuration, restart the MCP client and run `npm run build` from the checkout first.

### Tools

| Tool                             | Purpose                                                              |
| -------------------------------- | -------------------------------------------------------------------- |
| `get_runtime_overview`           | Share-safe Docker environment summary                                |
| `list_containers`                | Share-safe normalized container inventory by default                 |
| `inspect_container`              | Share-safe inspection by default; `privacy=internal` keeps full paths/IDs |
| `get_recent_events`              | Bounded Docker event stream                                          |
| `get_container_logs`             | Bounded, redacted container logs                                     |
| `sample_container_resources`     | One-shot CPU, memory, network, PID, and block-I/O sample             |
| `map_runtime_topology`           | Share-safe relationship graph by default                             |
| `investigate_container_incident` | Share-safe incident report by default                                |
| `audit_runtime_security`         | Share-safe security review by default                                |
| `capture_environment_snapshot`   | Captures a full local snapshot; returns a share-safe copy            |
| `compare_environment_snapshots`  | Share-safe diff by default; `privacy=internal` keeps full values     |
| `export_diagnostic_bundle`       | Sanitized status/events/snapshots with an explicit review warning    |
| `get_recording_status`           | SQLite integrity/retention status without the absolute DB path       |
| `delete_recorded_data`           | Deletes stored events and snapshots only after explicit confirmation |

All Docker resource operations are read-only. `delete_recorded_data` (and CLI `delete-recorded --confirm`) deletes LOCAL recorded events/snapshots/gaps after explicit confirmation and is destructive.

### Privacy and diagnostic sharing

Outputs are share-safe by default. Secret-like labels/env keys, credential-like values, personal home directories, sensitive path components (`.ssh`, `.aws`, `.kube`, `.docker`, `.env`, key/credential files), container identifiers, and network identifiers (IPs, MACs, gateways, aliases, endpoint/network IDs) are redacted or shortened in MCP/CLI outputs. `privacy=internal` (MCP) or `--internal` (CLI) explicitly opts into full local diagnostics for an authorized local user; it does not remove secret redaction.

`export_diagnostic_bundle` is always share-safe. It omits the absolute database path, sanitizes events/snapshots/topology, and includes a warning that bundles can still contain non-secret infrastructure metadata (Docker versions, network names, port mappings, image references). Stored snapshots and the local SQLite database retain full local diagnostic data; sharing is a separate, sanitized action. Redaction is pattern/structure-based and is not a guarantee of complete de-identification; review bundles before external distribution.

See [Security Model](docs/SECURITY_MODEL.md) and [Threat Model](docs/THREAT_MODEL.md).

## Configuration

Default endpoint: `/var/run/docker.sock`

| Variable                                | Default                   | Purpose                                                                                |
| --------------------------------------- | ------------------------- | -------------------------------------------------------------------------------------- |
| `DOCKER_HOST`                           | local Unix socket         | Local Unix socket, named pipe, or explicit TLS endpoint                                |
| `DOCKER_SOCKET`                         | `/var/run/docker.sock`    | Explicit Unix socket path                                                              |
| `DOCKER_NAMED_PIPE`                     | unset                     | Windows Docker named pipe                                                              |
| `DOCKER_CERT_PATH`                      | unset                     | Directory containing `ca.pem`, `cert.pem`, and `key.pem`                               |
| `DOCKER_TLS_VERIFY=1`                   | unset                     | Enables Docker TLS file settings                                                       |
| `DOCKCHRONICLE_SECURITY_PROFILE`        | `local-direct`            | `local-direct` or `hardened`                                                           |
| `DOCKCHRONICLE_FILTERED_DOCKER_SOCKET`  | unset                     | Required in hardened mode; points to a read-only filtered Docker proxy                 |
| `DOCKCHRONICLE_REQUEST_TIMEOUT_MS`      | `10000`                   | Positive Docker request timeout                                                        |
| `DOCKCHRONICLE_LOG_STREAM_TIMEOUT_MS`   | `5000`                    | Idle timeout for container log streams (reset on data)                                 |
| `DOCKCHRONICLE_EVENT_STREAM_TIMEOUT_MS` | `5000`                    | Idle timeout for Docker event streams (reset on data)                                  |
| `DOCKCHRONICLE_MAX_LOG_LINES`           | `200`                     | Maximum returned log lines                                                             |
| `DOCKCHRONICLE_MAX_LOG_BYTES`           | `65536`                   | Maximum returned log bytes                                                             |
| `DOCKCHRONICLE_MAX_EVENT_LINES`         | `200`                     | Maximum returned events                                                                |
| `DOCKCHRONICLE_RECORD_EVENTS`           | `0`                       | Set to `1` to enable opt-in local SQLite recording                                     |
| `DOCKCHRONICLE_DB_PATH`                 | user local data directory | SQLite database path                                                                   |
| `DOCKCHRONICLE_RETENTION_DAYS`          | `30`                      | Maximum snapshot/event retention                                                       |
| `DOCKCHRONICLE_MAX_DB_BYTES`            | `268435456`               | Maximum SQLite database size                                                           |
| `DOCKCHRONICLE_STRICT_STORAGE_LIMIT`    | `false`                   | Opt-in: refuse writes instead of exceeding the limit when compaction cannot enforce it |

Event streams reconnect automatically after an unexpected close/error by default (up to 5 attempts, capped exponential backoff starting at 250 ms). Reconnects replay a one-second overlap and deduplicate it; when reconnects are exhausted the collection resolves as incomplete with reason `reconnect_exhausted` and a `reconnect_attempts` count. The engine/API option `reconnect: false` preserves the previous reject-on-error behavior.

With strict storage enabled, the journal prunes the oldest snapshots/events inside the write transaction and refuses (and rolls back) a write when the retained rows cannot fit `DOCKCHRONICLE_MAX_DB_BYTES`. Non-strict mode keeps the newest rows per table and reports `storage_limit_enforced: false` with a reason when the limit cannot be enforced.

Unauthenticated remote TCP access is rejected.

Docker socket access is highly privileged and is not made safe merely by mounting it read-only. See [Security Model](docs/SECURITY_MODEL.md) and [Threat Model](docs/THREAT_MODEL.md).

For a deployment reference that keeps the raw Docker socket inside a filtered proxy and exposes only a proxy bridge socket to DockChronicle, see [the hardened proxy Compose example](examples/hardened-proxy/docker-compose.yml).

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
- Future commits use the GitHub noreply address; historical commits contain a personal email in metadata. History has not been rewritten. See [Git Identity and History](docs/GIT_IDENTITY.md).

See [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

Licensed under [Apache-2.0](LICENSE).
