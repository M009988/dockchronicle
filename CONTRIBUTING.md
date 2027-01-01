# Contributing

## Development

```bash
npm install
npm test
npm run typecheck
npm run lint
npm run format
npm run build
```

## Pull requests

- keep Docker operations read-only
- never add arbitrary Docker API passthrough
- use the `DockerEngine` interface for Docker access
- validate external Docker payloads with Zod models
- redact credentials before return or persistence
- bound logs and event outputs
- add focused tests for fixes

## Real-Docker tests

Real-Docker tests are opt-in and read-only:

```bash
DOCKER_HOST=unix:///var/run/docker.sock \
DOCKCHRONICLE_REAL_DOCKER_INTEGRATION=1 \
npm run test:real-docker
```
