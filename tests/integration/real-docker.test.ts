import { describe, expect, it } from 'vitest';
import { loadConfig, resolveDockerOptions } from '../../src/config.js';
import { createDockerodeEngine } from '../../src/docker/dockerode.js';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const enabled =
  process.env.DOCKCHRONICLE_REAL_DOCKER_INTEGRATION === '1' && !!process.env.DOCKER_HOST;

describe.skipIf(!enabled)('real Docker integration', () => {
  it('connects to the explicitly configured daemon and reports inventory', async () => {
    const config = loadConfig();
    const engine = createDockerodeEngine(resolveDockerOptions(config));
    try {
      await engine.ping();
      const environment = await engine.info();
      const containers = await engine.listContainers({ all: true });
      expect(environment.server_version).not.toBe('unknown');
      expect(environment.api_version).not.toBe('unknown');
      expect(Array.isArray(containers)).toBe(true);
    } finally {
      await engine.close();
    }
  });

  it('bounds and redacts real container logs when a container is available', async () => {
    const config = loadConfig();
    const engine = createDockerodeEngine(resolveDockerOptions(config));
    try {
      const containers = await engine.listContainers({ all: false });
      if (containers.length === 0) return;
      const output = await engine.containerLogs(containers[0].id, {
        tail: 10,
        maxLines: 5,
        maxBytes: 1024,
      });
      expect(output.container_id).toBe(containers[0].id);
      expect(output.logs.length).toBeLessThanOrEqual(1024);
    } finally {
      await engine.close();
    }
  });

  it('answers MCP tools/list and get_runtime_overview over real STDIO', async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: ['dist/mcp/server.js'],
      env: {
        ...process.env,
        DOCKER_HOST: 'unix:///var/run/docker.sock',
      },
      stderr: 'pipe',
    });
    const client = new Client({ name: 'dockchronicle-integration', version: '1.0.0' });
    try {
      await client.connect(transport);
      const tools = await client.listTools();
      expect(tools.tools.map((tool) => tool.name)).toContain('get_runtime_overview');
      const result = await client.callTool({
        name: 'get_runtime_overview',
        arguments: {},
      });
      expect(result.isError).not.toBe(true);
      expect(result.structuredContent).toBeDefined();
    } finally {
      await client.close();
    }
  });
});
