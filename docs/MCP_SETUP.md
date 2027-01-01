# MCP setup

## VS Code

Add a project or user MCP server entry that launches the built package:

```json
{
  "servers": {
    "dockchronicle": {
      "command": "node",
      "args": ["/absolute/path/to/dockchronicle/dist/mcp/server.js"],
      "env": {
        "DOCKER_HOST": "unix:///var/run/docker.sock",
        "DOCKCHRONICLE_SECURITY_PROFILE": "local-direct"
      }
    }
  }
}
```

For a published package, launch `npx --yes dockchronicle` only from a trusted registry and project.

## Claude Desktop

Configure an STDIO command for Claude Desktop:

```json
{
  "mcpServers": {
    "dockchronicle": {
      "command": "node",
      "args": ["/absolute/path/to/dockchronicle/dist/mcp/server.js"],
      "env": {
        "DOCKER_HOST": "unix:///var/run/docker.sock"
      }
    }
  }
}
```

Restart the desktop application after configuration.

## Security profile

The default `local-direct` profile uses the local Docker socket and discloses that Docker daemon access is highly privileged.

The `hardened` profile requires:

```text
DOCKCHRONICLE_SECURITY_PROFILE=hardened
DOCKCHRONICLE_FILTERED_DOCKER_SOCKET=/run/dockchronicle/docker.sock
```

The proxy socket must enforce read-only behavior and route allowlisting. DockChronicle does not claim that a socket mount or profile label is itself a security boundary.
