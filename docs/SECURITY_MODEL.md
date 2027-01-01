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

| Protection                   | Enforcement                                                                                                                                                          |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Read-only surface            | No mutating Docker operations in the `DockerEngine` interface or MCP tools.                                                                                          |
| No arbitrary API proxy       | No tool forwards arbitrary Docker API requests.                                                                                                                      |
| Zod input validation         | Every MCP tool input validated against a narrow schema before handling.                                                                                              |
| Output bounding              | Logs, inspect payloads, event lists, and metrics capped by lines and bytes.                                                                                          |
| Secret redaction             | Common credential patterns redacted; raw env values never exposed.                                                                                                   |
| ANSI/control sanitization    | Logs stripped of ANSI and terminal control characters.                                                                                                               |
| Untrusted data handling      | Logs, labels, image metadata treated as untrusted; never executed or interpreted.                                                                                    |
| No subprocess from user data | No `child_process` invoked with user or container data.                                                                                                              |
| No network listener          | STDIO only; no TCP listener opened by default.                                                                                                                       |
| Fail closed                  | Invalid security config → server refuses to start, not degrades to insecure.                                                                                         |
| Share-safe outputs           | MCP/CLI outputs redact secrets, personal paths, network identifiers, and full container IDs by default; `privacy=internal`/`--internal` is an explicit local opt-in. |
| DB path minimization         | Recording status and exports omit the absolute SQLite path; full local data remains in the local database.                                                           |
| Export warning               | Diagnostic bundles include a review warning about remaining non-secret infrastructure metadata.                                                                      |
| Metadata privacy             | Docker network settings (IPs, MACs, gateways, aliases, endpoint/network IDs) and container IDs are redacted/shortened for share-safe output.                         |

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

## 9. Diagnostic sharing and privacy modes

DockChronicle distinguishes **internal** local diagnostics from **share-safe** output. Internal analysis needs full container/network identifiers and host paths to assess risk; share-safe output is for MCP clients, CLI JSON, logs, and exported bundles that may leave the local trust boundary.

- **Share-safe default:** MCP/CLI tools redact secret-like labels/env keys, credential-like values, personal home directories, sensitive path components, container identifiers, and network identifiers (IPs, MACs, gateways, aliases, endpoint/network IDs). Network settings are sanitized structurally, not just by regex, so unexpected Docker fields cannot easily bypass the boundary.
- **Explicit internal opt-in:** MCP `privacy: "internal"` or CLI `--internal` retains full identifiers and host paths for an authorized local user. Secret redaction still applies. This is a conscious disclosure decision, not the default.
- **Database paths:** `get_recording_status`, CLI `recording`, and `export_diagnostic_bundle` omit the absolute SQLite path. The database itself and stored snapshots retain full local data; sharing is separate.
- **Snapshots/diffs:** `capture_environment_snapshot` stores a full snapshot locally and returns a share-safe copy. `compare_environment_snapshots` and CLI `diff` sanitize before diffing by default; `privacy=internal`/`--internal` compares full payloads.
- **Exports:** `export_diagnostic_bundle` is always share-safe and adds a `redaction` object with a warning. Bundles can still contain non-secret infrastructure metadata such as Docker versions, network names, port mappings, image references, and topology. Review before external distribution.
- **Limitations:** redaction is pattern/structure-based, not a guarantee of complete de-identification. It cannot remove arbitrary free-text secrets that do not match known patterns, cannot prevent a local user with full Docker/daemon access from reading the raw data, and does not make a privileged Docker endpoint safe. Encoded/encrypted secrets and unrelated personal data outside path/token patterns may remain.

## 10. Git identity and history

Historical commits contain the personal address `noonyabubakr1@gmail.com` in commit metadata. Future commits use the GitHub noreply address `255921871+M009988@users.noreply.github.com`. Historical rewriting has not been performed. See [Git Identity and History](GIT_IDENTITY.md) for configuration, the migration plan, and consequences for clones, forks, tags, signatures, and collaborators. Do not rewrite history or force-push without explicit human approval.
