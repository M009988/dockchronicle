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
import { DockChronicleJournal } from '../storage/journal.js';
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
import {
  redactContainerSummaryForShare,
  redactContainerId,
  redactDiagnosticBundleForShare,
  redactEndpointForShare,
  redactInspectionForShare,
  redactIncidentReportForShare,
  redactRecordingStatusForShare,
  redactSecurityFindingsForShare,
  redactSnapshotForShare,
  redactTopologyForShare,
  redactForShare,
} from '../util/privacy.js';

export function createMcpServer(
  engine: DockerEngine,
  config: DockChronicleConfig,
  journal?: DockChronicleJournal
): McpServer {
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
      const safeEnvironment = redactForShare(env) as typeof env;
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              { environment: safeEnvironment, security_profile: config.securityProfile },
              null,
              2
            ),
          },
        ],
        structuredContent: {
          environment: safeEnvironment,
          security_profile: config.securityProfile,
          endpoint: redactEndpointForShare(config.endpoint),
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
      inputSchema: z.object({
        all: z.boolean().optional().default(false),
        privacy: z.enum(['internal', 'share']).optional().default('share'),
      }),
    },
    async ({ all, privacy }) => {
      const containers = (await listContainers(engine, { all })).map(validateContainerSummary);
      const visible =
        privacy === 'internal'
          ? containers
          : containers.map((container) => redactContainerSummaryForShare(container));
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ count: visible.length, containers: visible }, null, 2),
          },
        ],
        structuredContent: { count: visible.length, containers: visible },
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
      inputSchema: z.object({
        container_id: z.string().min(1),
        privacy: z.enum(['internal', 'share']).optional().default('share'),
      }),
    },
    async ({ container_id, privacy }) => {
      const inspection = await inspectContainer(engine, container_id);
      validateContainerInspection(inspection);
      const visible =
        privacy === 'internal'
          ? inspection
          : (redactInspectionForShare(inspection) as typeof inspection);
      return {
        content: [{ type: 'text', text: JSON.stringify(visible, null, 2) }],
        structuredContent: { inspection: visible },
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
      const collection = await collectRecentEvents(engine, {
        since,
        until,
        limit: Math.min(limit, config.bounds.maxEventLines),
      });
      journal?.recordEvents(collection);
      const validated = collection.events.map((e) => validateDockerEvent(e));
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                count: validated.length,
                complete: collection.complete,
                dropped_frames: collection.dropped_frames,
                dropped_events: collection.dropped_events,
                reason: collection.reason,
                events: validated,
              },
              null,
              2
            ),
          },
        ],
        structuredContent: {
          count: validated.length,
          complete: collection.complete,
          dropped_frames: collection.dropped_frames,
          dropped_events: collection.dropped_events,
          reason: collection.reason,
          events: validated,
        },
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
      inputSchema: z.object({
        all: z.boolean().optional().default(false),
        privacy: z.enum(['internal', 'share']).optional().default('share'),
      }),
    },
    async ({ all, privacy }) => {
      const containers = await listContainers(engine, { all });
      const topology: RuntimeTopology = await collectTopology(engine, containers);
      validateRuntimeTopology(topology);
      const visible =
        privacy === 'internal' ? topology : (redactTopologyForShare(topology) as RuntimeTopology);
      return {
        content: [{ type: 'text', text: JSON.stringify(visible, null, 2) }],
        structuredContent: visible,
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
      inputSchema: z.object({
        container_id: z.string().min(1),
        privacy: z.enum(['internal', 'share']).optional().default('share'),
      }),
    },
    async ({ container_id, privacy }) => {
      const insp = await inspectContainer(engine, container_id);
      validateContainerInspection(insp);
      const eventCollection = await collectRecentEvents(engine, {
        limit: config.bounds.maxEventLines,
      });
      journal?.recordEvents(eventCollection, insp.id);
      const validatedEvents = filterEventsForContainer(
        eventCollection.events.map((e) => validateDockerEvent(e)),
        insp.id
      );
      const evidence = [
        makeEvidenceRecord(
          `docker:container:inspect:${insp.id}`,
          {
            inspection_summary: {
              state: insp.state,
              restart_count: insp.restart_count,
            },
          },
          {
            objectId: insp.id,
            redactionStatus: 'redacted',
            collectionStatus: 'complete',
            limitations: ['Normalized inspection fields only; raw Docker inspect payload omitted.'],
          }
        ),
        makeEvidenceRecord(
          `docker:events:${insp.id}`,
          {
            event_count: validatedEvents.length,
          },
          {
            objectId: insp.id,
            redactionStatus: 'sanitized',
            collectionStatus: eventCollection.complete ? 'complete' : 'partial',
            limitations: eventCollection.complete
              ? ['Container-specific events filtered from the bounded collection.']
              : [
                  `Event collection incomplete: ${eventCollection.reason ?? 'interrupted'}; ${eventCollection.dropped_frames} dropped frames; ${eventCollection.dropped_events} dropped events.`,
                ],
          }
        ),
      ];
      const ctx = {
        containerId: insp.id,
        containerName: insp.name,
        now: new Date().toISOString(),
        inspectionEvidenceId: evidence[0].evidence_id,
        eventEvidenceId: evidence[1].evidence_id,
      };
      const findings = runDiagnosticRules(ctx, insp, validatedEvents);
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
        event_collection: eventCollection,
      };
      validateIncidentReport(report);
      const visible =
        privacy === 'internal'
          ? report
          : (redactIncidentReportForShare(report, insp.id) as typeof report);
      return {
        content: [{ type: 'text', text: JSON.stringify(visible, null, 2) }],
        structuredContent: visible,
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
      inputSchema: z.object({
        all: z.boolean().optional().default(false),
        privacy: z.enum(['internal', 'share']).optional().default('share'),
      }),
    },
    async ({ all, privacy }) => {
      const containers = await listContainers(engine, { all });
      const inspections = [];
      const skippedContainers: Array<{ container_id: string; reason: string }> = [];
      for (const container of containers) {
        try {
          inspections.push({
            inspection: validateContainerInspection(await inspectContainer(engine, container.id)),
          });
        } catch (error) {
          skippedContainers.push({
            container_id: container.id,
            reason:
              error instanceof Error ? error.message.slice(0, 256) : 'Container inspection failed',
          });
        }
      }
      const findings = auditContainerSecurity(inspections);
      findings.forEach(validateSecurityFinding);
      const visibleFindings =
        privacy === 'internal'
          ? findings
          : (redactSecurityFindingsForShare(findings) as typeof findings);
      const visibleSkipped =
        privacy === 'internal'
          ? skippedContainers
          : skippedContainers.map((entry) => ({
              ...entry,
              container_id: redactContainerId(entry.container_id),
            }));
      const coverage =
        skippedContainers.length === 0
          ? 'complete'
          : inspections.length === 0
            ? 'unavailable'
            : 'partial';
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                containers_scanned: inspections.length,
                containers_skipped: visibleSkipped,
                coverage,
                count: visibleFindings.length,
                findings: visibleFindings,
              },
              null,
              2
            ),
          },
        ],
        structuredContent: {
          containers_scanned: inspections.length,
          containers_skipped: visibleSkipped,
          coverage,
          count: visibleFindings.length,
          findings: visibleFindings,
        },
      };
    }
  );

  server.registerTool(
    'capture_environment_snapshot',
    {
      title: 'Capture Environment Snapshot',
      description:
        'Captures an allowlisted, normalized Docker environment snapshot when recording is enabled.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({}),
    },
    async () => {
      if (!journal) {
        return {
          isError: true,
          content: [
            { type: 'text', text: 'Recording is disabled. Set DOCKCHRONICLE_RECORD_EVENTS=1.' },
          ],
        };
      }
      const environment = await collectEnvironment(engine);
      const containers = await listContainers(engine, { all: true });
      const topology = await collectTopology(engine, containers);
      const snapshot = journal.captureSnapshot({
        environment,
        containers,
        topology,
        captured_without_logs: true,
        captured_without_environment_values: true,
      });
      const publicSnapshot = redactSnapshotForShare(snapshot);
      return {
        content: [{ type: 'text', text: JSON.stringify(publicSnapshot, null, 2) }],
        structuredContent: publicSnapshot,
      };
    }
  );

  server.registerTool(
    'compare_environment_snapshots',
    {
      title: 'Compare Environment Snapshots',
      description: 'Compares two stored normalized snapshots and reports meaningful changes.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({
        base_snapshot_id: z.string().uuid(),
        comparison_snapshot_id: z.string().uuid(),
        privacy: z.enum(['internal', 'share']).optional().default('share'),
      }),
    },
    async ({ base_snapshot_id, comparison_snapshot_id, privacy }) => {
      if (!journal) {
        return {
          isError: true,
          content: [
            { type: 'text', text: 'Recording is disabled. Set DOCKCHRONICLE_RECORD_EVENTS=1.' },
          ],
        };
      }
      const diff =
        privacy === 'internal'
          ? journal.compareSnapshots(base_snapshot_id, comparison_snapshot_id)
          : journal.compareSnapshots(base_snapshot_id, comparison_snapshot_id, { share: true });
      if (!diff) {
        return {
          isError: true,
          content: [{ type: 'text', text: 'One or both snapshot IDs were not found.' }],
        };
      }
      return {
        content: [{ type: 'text', text: JSON.stringify(diff, null, 2) }],
        structuredContent: diff,
      };
    }
  );

  server.registerTool(
    'export_diagnostic_bundle',
    {
      title: 'Export Diagnostic Bundle',
      description:
        'Exports redacted recording status, recent events, and snapshots for diagnostics.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({
        container_id: z.string().min(1).optional(),
        limit: z.number().int().min(1).max(500).optional().default(200),
      }),
    },
    async ({ container_id, limit }) => {
      if (!journal) {
        return {
          isError: true,
          content: [
            { type: 'text', text: 'Recording is disabled. Set DOCKCHRONICLE_RECORD_EVENTS=1.' },
          ],
        };
      }
      const bundle = {
        exported_at: new Date().toISOString(),
        status: journal.status(),
        events: journal.getEvents(container_id, limit),
        snapshots: journal.listSnapshots(20),
      };
      const safeBundle = redactDiagnosticBundleForShare(bundle);
      return {
        content: [{ type: 'text', text: JSON.stringify(safeBundle, null, 2) }],
        structuredContent: safeBundle,
      };
    }
  );

  server.registerTool(
    'get_recording_status',
    {
      title: 'Get Recording Status',
      description: 'Reports opt-in storage status, integrity, retention, and recording counts.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({}),
    },
    async () => {
      const status = journal
        ? redactRecordingStatusForShare(journal.status())
        : {
            enabled: false,
            event_count: 0,
            snapshot_count: 0,
            gap_count: 0,
            integrity: 'ok' as const,
            db_bytes: 0,
            max_db_bytes: config.storage.maxDbBytes,
            retention_days: config.storage.retentionDays,
          };
      return {
        content: [{ type: 'text', text: JSON.stringify(status, null, 2) }],
        structuredContent: status,
      };
    }
  );

  server.registerTool(
    'delete_recorded_data',
    {
      title: 'Delete Recorded Data',
      description: 'Deletes all opt-in events, snapshots, and recording gaps from local storage.',
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: false,
      },
      inputSchema: z.object({ confirm: z.literal(true) }),
    },
    async ({ confirm }) => {
      if (!confirm || !journal) {
        return {
          isError: true,
          content: [
            { type: 'text', text: 'Recorded data deletion is unavailable or not confirmed.' },
          ],
        };
      }
      journal.deleteAll();
      return {
        content: [{ type: 'text', text: JSON.stringify({ deleted: true }, null, 2) }],
        structuredContent: { deleted: true },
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
  const journal = config.storage.recordEvents
    ? new DockChronicleJournal(config.storage)
    : undefined;
  const server = createMcpServer(engine, config, journal);
  const transport = new StdioServerTransport();
  await server.connect(transport);
  const close = async () => {
    journal?.close();
    await engine.close();
  };
  process.once('SIGINT', () => void close());
  process.once('SIGTERM', () => void close());
}

main().catch((err) => {
  process.stderr.write(
    `[dockchronicle] failed to start: ${err instanceof Error ? err.message : String(err)}\n`
  );
  process.exit(1);
});
