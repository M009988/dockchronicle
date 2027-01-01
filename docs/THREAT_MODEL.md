# Threat Model — DockChronicle

**Status:** Phase 0 foundation (approved)  
**Owner:** Principal Architect  
**Method:** Informal STRIDE. Reviewed each phase; updated when the security surface changes.

## 1. Purpose

DockChronicle connects to a local Docker daemon. Docker documents that a user controlling a rootful daemon can use container mounts to modify the host filesystem. This threat model assumes the MCP server process is **trusted by the local user** but must not amplify daemon authority, leak secrets, or become a confused-deputy vector for an AI assistant.

## 2. Assets

| Asset                               | Sensitivity | Protection need                                              |
| ----------------------------------- | ----------- | ------------------------------------------------------------ |
| Docker daemon socket / API endpoint | Critical    | Full daemon authority (root-equivalent on rootful daemon)    |
| Container logs                      | Moderate    | May contain secrets, PII, credentials, prompt-injection text |
| Container inspect metadata          | Moderate    | Env values, mounts, labels, image references                 |
| Local SQLite journal (phase 2)      | Moderate    | Event history, configuration snapshots                       |
| MCP tool results                    | Moderate    | Returned to the AI assistant / client                        |
| MCP server process                  | Critical    | Reads the socket; must not expose mutating surface           |

## 3. Trust boundary

The trust boundary is the **MCP server process ↔ Docker daemon endpoint**. Everything inside the process (collectors, analysis, MCP handler) is trusted to the same degree as the local user who launched it. The MCP server is explicitly **not** a security boundary that restricts what the daemon can do — it is a read-oriented client that inherits the full authority of the socket it connects to.

Two access profiles are distinguished (docs/SECURITY_MODEL.md):

1. **Local direct:** process connects directly to the local socket. Full daemon authority inherited. Convenient for an explicitly trusted local user; prominently disclosed.
2. **Hardened:** server connects to a method/route allowlisting proxy or Docker authorization plugin. The filtered endpoint is used, never bypassed.

## 4. Threat analysis (STRIDE)

| #   | Threat                                                                                                                  | STRIDE                                     | Impact                                                     | Likelihood | Mitigation                                                                                                                                                     | Residual                           |
| --- | ----------------------------------------------------------------------------------------------------------------------- | ------------------------------------------ | ---------------------------------------------------------- | ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------- |
| T1  | AI assistant issues a prompt-injection payload embedded in container logs; server treats log text as instructions       | Injection                                  | Unintended tool behavior / data exfiltration via assistant | Medium     | Logs are data, never instructions. Tool schemas are static and Zod-validated. Assistant cannot define new tools.                                               | Low                                |
| T2  | Credentials / secrets leaked in tool results or logs                                                                    | Information disclosure                     | Secret exposure to client / logs                           | Medium     | Redact common credential patterns. Never expose raw env values. Cap log bytes/lines. Redact inspect output.                                                    | Low                                |
| T3  | Compromised MCP server uses socket access to mutate containers (start/stop/delete/mount host paths)                     | Elevation of privilege                     | Host filesystem compromise via rootful daemon              | High       | No mutating tools exposed. Interface is read-only by design. Disclose full daemon authority in local-direct profile. Hardened profile uses allowlisting proxy. | Medium (inherent to socket access) |
| T4  | Unauthenticated remote TCP Docker endpoint configured                                                                   | Spoofing / elevation                       | Remote attackers gain daemon access                        | High       | Reject unauthenticated remote TCP at config validation. Fail closed. Unix socket / named pipe preferred; TLS where implemented.                                | Low                                |
| T5  | Unbounded logs / inspect payload returned to client                                                                     | Denial of service / information disclosure | Client context exhaustion, secret leakage                  | High       | Hard byte/line caps on all outputs. Truncate with explicit notice.                                                                                             | Low                                |
| T6  | Arbitrary shell/filesystem access exposed to LLM                                                                        | Injection                                  | Host compromise                                            | High       | No child_process from user data. No shell interpretation. No arbitrary filesystem tool.                                                                        | Low                                |
| T7  | Event stream silent gap mistaken for complete history                                                                   | Integrity / misleading                     | Missed incidents, false "all clear"                        | Medium     | Record stream interruptions and recovery; explicitly mark recording gaps.                                                                                      | Low                                |
| T8  | SQLite journal grows unbounded (phase 2)                                                                                | Denial of service                          | Disk exhaustion                                            | Medium     | Configurable retention + size limits; enforced at write time.                                                                                                  | Low                                |
| T9  | Stale/hardcoded Docker API version breaks against newer daemon                                                          | Reliability                                | Failed collection, misleading errors                       | Low        | Negotiate API version; degrade gracefully; report incompatibility.                                                                                             | Low                                |
| T10 | Diagnostic exports/status leak absolute DB paths, host paths, network identifiers, container IDs, or unsanitized events | Information disclosure                     | Infra/PII exposure outside the local trust boundary        | Medium     | Share-safe outputs default; internal mode is explicit; DB paths omitted; network/topology/status/events/snapshots sanitized; export warning added.             | Low-Medium (pattern-based limits)  |

## 5. Security requirements (non-negotiable)

- No claim that mounting `docker.sock` read-only makes the Docker HTTP API read-only.
- No arbitrary subprocess execution from user or container data.
- No shell interpretation of user or container data.
- No arbitrary filesystem access supplied by an LLM.
- Never expose raw environment-variable values.
- Treat diagnostic exports and status as shareable by default: omit absolute DB paths, sanitize events/snapshots/topology, and add a review warning; internal mode requires explicit opt-in.
- Redact common credential patterns, personal paths, and sensitive path components in shared outputs while preserving full data for local/internal analysis.
- Limit log bytes and lines. Sanitize ANSI and terminal control characters.
- Treat logs, labels, image metadata, and environment-derived content as untrusted data.
- Prompt-injection text found in logs must never be treated as instructions.
- No network listener by default.
- No unauthenticated TCP Docker access.
- Fail closed when security configuration is invalid.
- No secrets committed to the repository.

## 6. Secure proxy negative tests (if a hardened proxy is developed)

Test against: POST, PUT, PATCH, DELETE, unknown routes, API version prefix variations, encoded paths, method-override headers, streaming endpoints, rejected requests. A custom security gateway is not written casually and is not claimed secure without these negative tests plus this threat model.

## 7. Review cadence

Re-review this threat model before each release and whenever a new tool, collector, or storage feature is added.
