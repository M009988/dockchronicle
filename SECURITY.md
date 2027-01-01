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
