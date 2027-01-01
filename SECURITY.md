# Security Policy

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability.

Use GitHub Security Advisories for this repository and include:

- affected version or commit
- reproducible steps
- impact and required Docker/MCP configuration
- any relevant logs with credentials removed

## Supported scope

Security fixes are accepted for the MCP server, CLI, Docker engine adapter, normalized models, collectors, analysis rules, redaction, and configuration.

Docker daemon access is highly privileged. DockChronicle is not a security boundary, and mounting a Docker socket grants effective daemon authority.

## Privacy and diagnostic sharing

MCP/CLI outputs are share-safe by default. Secret-like labels and env keys, credential-like values, personal home directories, sensitive path components, container identifiers, and network identifiers (IPs, MACs, gateways, aliases, endpoint/network IDs) are redacted or shortened. `privacy=internal` (MCP) or `--internal` (CLI) is an explicit opt-in for authorized local diagnostics; it does not disable secret redaction.

`export_diagnostic_bundle` is always share-safe. It omits absolute database paths, sanitizes events/snapshots/topology, and includes a warning that bundles can still contain non-secret infrastructure metadata. Full local snapshots and SQLite data remain available locally; sharing is separate and sanitized. Redaction is pattern/structure-based and not a complete de-identification guarantee. See [Privacy and diagnostic sharing](README.md#privacy-and-diagnostic-sharing) and [Security Model](docs/SECURITY_MODEL.md).

## Git identity and history

Future commits use the GitHub-provided private noreply address `255921871+M009988@users.noreply.github.com`. Historical commits contain the personal address `noonyabubakr1@gmail.com` in commit metadata. Historical rewriting has not been performed. Do not rewrite history or force-push without explicit approval; see [Git Identity and History](docs/GIT_IDENTITY.md) for the configuration, migration plan, and consequences for clones, forks, tags, signatures, and collaborators.
