# Security Model — DockChronicle

**Status:** Implemented (read-only Docker surface; local deletion is destructive for local data only)
**Owner:** Principal Architect

## 1. Core premise

Docker daemon access is highly privileged. A read-only MCP tool is **not** a security boundary. DockChronicle inherits the full authority of the Docker endpoint it connects to. This document defines how that authority is handled, disclosed, and contained.

## 2. Access profiles

### Profile A — Local direct (default)

The MCP server connects directly to the configured local Docker endpoint (Unix socket `/var/run/docker.sock` by default, or Windows named pipe).

- Convenient for an explicitly trusted local user.
- **Prominent disclosure:** the process inherits full Docker daemon authority. On a rootful daemon that includes host filesystem modification via container mounts.
- The user is responsible for socket file permissions and for running the server only as a trusted local user.
- No unauthenticated remote TCP endpoint is permitted. If a remote TCP endpoint is configured without TLS/auth, the server fails closed and refuses to start.

### Profile B — Hardened

The MCP server connects to a filtered endpoint: a method-and-route allowlisting API proxy, or a Docker authorization plugin (AuthZ plugin).

- The server connects to the filtered endpoint and **never bypasses it**.
- Only read-oriented routes/methods are allowlisted (GET on container/json, container/_/json, stats, events, info, version, network/_, volume/*).
- Mutating routes (POST /containers/create, /start, /stop, /restart, /exec, /images/*, /prune, etc.) are rejected by the proxy, not by the MCP server.

If a secure proxy integration is developed, it is tested against: POST, PUT, PATCH, DELETE, unknown routes, API version prefix variations, encoded paths, method-override headers, streaming endpoints, and rejected requests. It is not claimed secure without negative tests and a threat model.

## 3. What the MCP server is NOT

- Not a CVE scanner or compliance certification.
- Not a security boundary between an untrusted client and the Docker daemon.
- Not a replacement for socket permissions, rootless Docker, or daemon authorization plugins.
- Not a multi-tenant isolation mechanism.

## 4. Protections (enforced in code)

| Protection                   | Enforcement                                                                       |
| ---------------------------- | --------------------------------------------------------------------------------- |
| Read-only surface            | No mutating Docker operations in the `DockerEngine` interface or MCP tools.       |
| No arbitrary API proxy       | No tool forwards arbitrary Docker API requests.                                   |
| Zod input validation         | Every MCP tool input validated against a narrow schema before handling.           |
| Output bounding              | Logs, inspect payloads, event lists, and metrics capped by lines and bytes.       |
| Secret redaction             | Common credential patterns redacted; raw env values never exposed.                |
| ANSI/control sanitization    | Logs stripped of ANSI and terminal control characters.                            |
| Untrusted data handling      | Logs, labels, image metadata treated as untrusted; never executed or interpreted. |
| No subprocess from user data | No `child_process` invoked with user or container data.                           |
| No network listener          | STDIO only; no TCP listener opened by default.                                    |
| Fail closed                  | Invalid security config → server refuses to start, not degrades to insecure.      |

## 5. Logging safety

- Credential patterns (password, token, secret, key, aws, github, etc.) redacted before any log output.
- Log line and byte caps enforced.
- ANSI escape sequences stripped.
- Prompt-injection text in logs treated as data, never instruction.

## 6. Secrets

- No secrets committed to the repository (enforced by CI secret scanning + git-secrets style check).
- Configuration references daemon socket path only; no credentials stored by the server.

## 7. Responsibility matrix

| Concern                           | DockChronicle        | Operator / user  |
| --------------------------------- | -------------------- | ---------------- |
| Read-only tool surface            | Enforced             | —                |
| Socket file permissions           | —                    | Operator         |
| Rootless vs rootful daemon        | Disclosed            | Operator         |
| AuthZ proxy / filtered endpoint   | Supports (profile B) | Operator deploys |
| Host firewall / network isolation | —                    | Operator         |
| Secret management in containers   | —                    | Operator         |

## 8. Destructive local deletion

Local recording deletion (`delete_recorded_data` MCP tool requiring `confirm`, CLI `delete-recorded --confirm`, journal `deleteAll`) deletes local recorded events, snapshots, and gaps only. It is destructive and irreversible for that local data. It does not mutate Docker resources; all Docker operations remain read-only.
