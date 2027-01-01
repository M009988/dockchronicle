# Release

## GitHub About

Use this description in repository settings:

> Local-first Docker runtime incident intelligence exposed through an MCP server and read-only JSON CLI.

## v0.1.0 tag

Create the first release tag after CI is green:

```bash
git tag -a v0.1.0 -m "DockChronicle v0.1.0"
git push origin v0.1.0
```

Create a GitHub Release for `v0.1.0` and use this template:

````markdown
## DockChronicle v0.1.0

Initial source release of a local-first Docker runtime incident intelligence MCP server and read-only JSON CLI.

### Included

- Runtime overview and normalized container inventory
- Bounded, redacted container logs and recent Docker events
- Container resource samples
- Runtime topology mapping
- Restart-loop, confirmed-OOM, health-check, and abnormal-exit rules
- Runtime security review
- MCP STDIO tools and JSON CLI commands
- Docker-free unit tests and opt-in real-Docker/MCP integration tests

### Requirements

- Node.js 20.19+ (20.x), 22.12+ (22.x/23.x), or 24+; Node 21 is excluded. Tested on 20.19.0, 22.12.0, 22.13.1, 22.14.0, 23.11.1, 24.14.1, and 26.15.1.
- A local Docker socket or explicitly configured hardened proxy/TLS endpoint

### Verification

- `npm test`
- `npm run typecheck`
- `npm run lint`
- `npm run format`
- `npm run build`
- `npm audit`
- `npm run package:check`

### Installation

Install from source until npm publication is completed:

```bash
git clone https://github.com/M009988/dockchronicle.git
cd dockchronicle
npm install
npm run build
npm link
dockchronicle-cli --help
```
````

````

## Preconditions

- CI is green on `main`.
- `package.json`, `package-lock.json`, and `server.json` describe the exact intended release and have matching versions.
- The npm package version is correct and `server.json` is included in package files.
- `NPM_TOKEN` is configured as a GitHub Actions secret.
- The GitHub repository permits trusted publishing or the configured npm automation token.
- All sample logs and fixtures are free of credentials.
- No Git history rewrite or force-push is part of the release; see [Git Identity and History](GIT_IDENTITY.md).

## Publish

1. Update the version in `package.json`, `package-lock.json`, and `server.json`.
2. Verify the versions match and run:

   ```bash
   npm ci
   npm test
   npm run typecheck
   npm run lint
   npm run format
   npm run build
   npm audit
   npm run package:check
   ```

3. Commit and tag the release.
4. Create a GitHub release.
5. The `Release` workflow publishes to npm with npm provenance only after the human-approved release.

## Release approval

Publishing is a separate, human-approved action. Do not trigger or allow the release workflow without explicit approval, and do not publish a package or create a GitHub release as part of ordinary development.

## Package smoke test

After publishing:

```bash
npx --yes dockchronicle@<version>
npm view dockchronicle@<version> dist-tags
```

## Rollback

Do not remove an already-published package without an operational and security decision. Publish a patched version, document the affected release, and deprecate only if necessary.
````
