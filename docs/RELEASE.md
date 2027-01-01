# Release

## Preconditions

- CI is green on `main`.
- `package.json` and `package-lock.json` describe the exact intended release.
- The npm package version is correct.
- `NPM_TOKEN` is configured as a GitHub Actions secret.
- The GitHub repository permits trusted publishing or the configured npm automation token.
- All sample logs and fixtures are free of credentials.

## Publish

1. Update the version in `package.json` and `package-lock.json`.
2. Run:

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
5. The `Release` workflow publishes to npm with npm provenance.

## Package smoke test

After publishing:

```bash
npx --yes dockchronicle@<version> --help
npm view dockchronicle@<version> dist-tags
```

## Rollback

Do not remove an already-published package without an operational and security decision. Publish a patched version, document the affected release, and deprecate only if necessary.
