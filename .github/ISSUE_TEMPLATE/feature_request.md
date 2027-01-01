---
name: Feature request
about: Propose a read-only DockChronicle feature
labels: enhancement
---

## Real-world problem

Describe the operational or incident-response problem.

## Proposed read-only solution

Specify the MCP tool, CLI command, input, and output behavior.

## Read-only constraint

- [ ] No container create, start, stop, restart, remove, exec, pull, push, build, prune, or arbitrary Docker API proxy
- [ ] Output is bounded and redacted
- [ ] Docker payloads are normalized with Zod
- [ ] Evidence and confidence are deterministic where diagnostics are involved

## Acceptance criteria

- [ ] Unit or contract test added
- [ ] Documentation updated
- [ ] Security implications reviewed
