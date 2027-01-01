# Support

## Troubleshooting

Use the [bug report template](.github/ISSUE_TEMPLATE/bug_report.yml) and include:

- DockChronicle version
- Node.js and Docker versions
- MCP client or CLI command
- Docker API version
- Redacted error output
- Reproduction steps

## Before reporting

Run:

```bash
npm test
npm run typecheck
npm run build
```

Do not include Docker tokens, registry passwords, environment variables, private keys, or unredacted logs.
