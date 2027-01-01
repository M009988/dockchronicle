/**
 * DockChronicle MCP server (STDIO).
 *
 * Registers the Phase 1 read-oriented tool set over StdioServerTransport.
 * Every tool has a narrow Zod input schema, bounded/redacted output, and a
 * clear description. No tool forwards arbitrary Docker API requests.
 */

import { McpServer } from '@modelcontextprotocol/server';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import * as z from 'zod/v4';
import type { DockerEngine } from '../docker/index.js';
import { createDockerodeEngine, resolveDockerOptions } from '../docker/index.js';
import {
  collectEnvironment,
  listContainers,
  inspectContainer,
  collectContainerLogs,
  collectRecentEvents,
  collectResourceSample,
  filterEventsForContainer,
} from '../collectors/index.js';
import { collectTopology } from '../collectors/topology.js';
import { runDiagnosticRules } from '../analysis/rules.js';
import { auditContainerSecurity } from '../analysis/security.js';
import {
  validateContainerInspection,
  validateContainerSummary,
  validateDockerEvent,
  validateEnvironment,
  validateLogOutput,
  validateResourceSample,
  validateRuntimeTopology,
  validateSecurityFinding,
  validateIncidentReport,
  makeEvidenceRecord,
} from '../models/index.js';
import type { LogOutput, ResourceSample, RuntimeTopology } from '../models/index.js';
import { loadConfig, DockChronicleConfig } from '../config.js';

export function createMcpServer(engine: DockerEngine, config: DockChronicleConfig): McpServer {
  const server = new McpServer({
    name: 'dockchronicle',
    version: '0.1.0',
  });

  server.registerTool(
    'get_runtime_overview',
    {
      title: 'Runtime Overview',
      description:
        'Returns a sanitized summary of the Docker environment and endpoint configuration.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({}),
    },
    async () => {
      const env = validateEnvironment(await collectEnvironment(engine));
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              { environment: env, security_profile: config.securityProfile },
              null,
              2
            ),
          },
        ],
        structuredContent: {
          environment: env,
          security_profile: config.securityProfile,
          endpoint: config.endpoint,
        },
      };
    }
  );

  server.registerTool(
    'list_containers',
    {
      title: 'List Containers',
      description:
        'Lists containers with a bounded, normalized summary. Set all=true to include stopped containers.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({ all: z.boolean().optional().default(false) }),
    },
    async ({ all }) => {
      const containers = (await listContainers(engine, { all })).map(validateContainerSummary);
      return {
        content: [
          { type: 'text', text: JSON.stringify({ count: containers.length, containers }, null, 2) },
        ],
        structuredContent: { count: containers.length, containers },
      };
    }
  );

  server.registerTool(
    'inspect_container',
    {
      title: 'Inspect Container',
      description:
        'Returns a normalized container inspection with env values and secrets redacted.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({ container_id: z.string().min(1) }),
    },
    async ({ container_id }) => {
      const insp = await inspectContainer(engine, container_id);
      validateContainerInspection(insp);
      return {
        content: [{ type: 'text', text: JSON.stringify(insp, null, 2) }],
        structuredContent: { inspection: insp },
      };
    }
  );

  server.registerTool(
    'get_recent_events',
    {
      title: 'Recent Docker Events',
      description: 'Returns recent Docker events from the daemon event stream, bounded and typed.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({
        since: z.string().optional(),
        until: z.string().optional(),
        limit: z.number().int().min(1).max(500).optional().default(config.bounds.maxEventLines),
      }),
    },
    async ({ since, until, limit }) => {
      const events = await collectRecentEvents(engine, {
        since,
        until,
        limit: Math.min(limit, config.bounds.maxEventLines),
      });
      const validated = events.map((e) => validateDockerEvent(e));
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ count: validated.length, events: validated }, null, 2),
          },
        ],
        structuredContent: { count: validated.length, events: validated },
      };
    }
  );

  server.registerTool(
    'get_container_logs',
    {
      title: 'Container Logs',
      description:
        'Returns bounded, redacted container logs. ANSI stripped; credential patterns redacted.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({
        container_id: z.string().min(1),
        tail: z.number().int().min(1).max(10000).optional().default(100),
        since: z.string().optional(),
        maxLines: z.number().int().min(1).max(5000).optional().default(config.bounds.maxLogLines),
        maxBytes: z
          .number()
          .int()
          .min(1)
          .max(1024 * 1024)
          .optional()
          .default(config.bounds.maxLogBytes),
      }),
    },
    async ({ container_id, tail, since, maxLines, maxBytes }) => {
      const output: LogOutput = await collectContainerLogs(engine, container_id, {
        tail: Math.min(tail, 10000),
        since,
        maxLines: Math.min(maxLines, config.bounds.maxLogLines),
        maxBytes: Math.min(maxBytes, config.bounds.maxLogBytes),
      });
      validateLogOutput(output);
      return {
        content: [{ type: 'text', text: output.logs }],
        structuredContent: output,
      };
    }
  );

  server.registerTool(
    'sample_container_resources',
    {
      title: 'Sample Container Resources',
      description: 'Returns a one-shot CPU/memory resource sample for a container.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({ container_id: z.string().min(1) }),
    },
    async ({ container_id }) => {
      const sample: ResourceSample = await collectResourceSample(engine, container_id);
      validateResourceSample(sample);
      return {
        content: [{ type: 'text', text: JSON.stringify(sample, null, 2) }],
        structuredContent: { sample },
      };
    }
  );

  server.registerTool(
    'map_runtime_topology',
    {
      title: 'Runtime Topology',
      description: 'Maps observed container→image/network/volume/compose/port relationships.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({ all: z.boolean().optional().default(false) }),
    },
    async ({ all }) => {
      const containers = await listContainers(engine, { all });
      const topology: RuntimeTopology = await collectTopology(engine, containers);
      validateRuntimeTopology(topology);
      return {
        content: [{ type: 'text', text: JSON.stringify(topology, null, 2) }],
        structuredContent: topology,
      };
    }
  );

  server.registerTool(
    'investigate_container_incident',
    {
      title: 'Investigate Container Incident',
      description:
        'Reconstructs an incident for a container using deterministic rules (restart loop, confirmed OOM) with evidence-backed findings.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({ container_id: z.string().min(1) }),
    },
    async ({ container_id }) => {
      const insp = await inspectContainer(engine, container_id);
      validateContainerInspection(insp);
      const events = await collectRecentEvents(engine, {
        limit: config.bounds.maxEventLines,
      });
      const validatedEvents = filterEventsForContainer(
        events.map((e) => validateDockerEvent(e)),
        insp.id
      );
      const evidence = [
        makeEvidenceRecord(`docker:container:inspect:${insp.id}`, {
          inspection_summary: { id: insp.id, state: insp.state, restart_count: insp.restart_count },
        }),
        makeEvidenceRecord(`docker:events:${insp.id}`, {
          event_count: validatedEvents.length,
        }),
      ];
      const ctx = {
        containerId: insp.id,
        containerName: insp.name,
        now: new Date().toISOString(),
      };
      const findings = runDiagnosticRules(ctx, insp, validatedEvents);
      for (const finding of findings) {
        finding.evidence_ids = evidence.map((record) => record.evidence_id);
      }
      const report = {
        container_id: insp.id,
        container_name: insp.name,
        title: `Incident investigation: ${container_id}`,
        summary:
          findings.length === 0
            ? 'No diagnostic rules matched.'
            : `${findings.length} finding(s) detected.`,
        generated_at: new Date().toISOString(),
        findings,
        evidence,
      };
      validateIncidentReport(report);
      return {
        content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
        structuredContent: report,
      };
    }
  );

  server.registerTool(
    'audit_runtime_security',
    {
      title: 'Runtime Security Audit',
      description:
        'Reviews observed container configuration for privileged mode, host namespaces, socket mounts, capabilities, resource limits, ports, root users, and health checks.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({ all: z.boolean().optional().default(false) }),
    },
    async ({ all }) => {
      const containers = await listContainers(engine, { all });
      const inspections = [];
      for (const container of containers) {
        try {
          inspections.push({
            inspection: validateContainerInspection(await inspectContainer(engine, container.id)),
          });
        } catch {
          // A stopped or inaccessible container should not prevent auditing the rest.
        }
      }
      const findings = auditContainerSecurity(inspections);
      findings.forEach(validateSecurityFinding);
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              { containers_scanned: inspections.length, count: findings.length, findings },
              null,
              2
            ),
          },
        ],
        structuredContent: {
          containers_scanned: inspections.length,
          count: findings.length,
          findings,
        },
      };
    }
  );

  return server;
}

async function main() {
  const config = loadConfig();
  const opts = resolveDockerOptions(config);
  const engine = createDockerodeEngine(opts);
  await engine.ping();

  const server = createMcpServer(engine, config);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  process.stderr.write(
    `[dockchronicle] failed to start: ${err instanceof Error ? err.message : String(err)}\n`
  );
  process.exit(1);
});
