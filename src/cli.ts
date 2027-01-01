#!/usr/bin/env node

import {
  collectEnvironment,
  collectContainerLogs,
  collectRecentEvents,
  inspectContainer,
  listContainers,
  filterEventsForContainer,
} from './collectors/index.js';
import { collectTopology } from './collectors/topology.js';
import { runDiagnosticRules } from './analysis/rules.js';
import { auditContainerSecurity } from './analysis/security.js';
import { loadConfig, resolveDockerOptions } from './config.js';
import { createDockerodeEngine } from './docker/index.js';
import { makeEvidenceRecord } from './models/index.js';
import { DockChronicleJournal } from './storage/journal.js';
import {
  redactContainerId,
  redactContainerSummaryForShare,
  redactDiagnosticBundleForShare,
  redactEndpointForShare,
  redactForShare,
  redactIncidentReportForShare,
  redactRecordingStatusForShare,
  redactSecurityFindingsForShare,
  redactSnapshotForShare,
  redactTopologyForShare,
} from './util/privacy.js';

const usage = `dockchronicle - Local-first Docker runtime intelligence

Usage:
  dockchronicle overview
  dockchronicle list [--all]
  dockchronicle logs <container-id> [--tail 100] [--since <time>] [--max-lines 200] [--max-bytes 65536]
  dockchronicle incident <container-id>
  dockchronicle topology [--all]
  dockchronicle audit [--all]
  dockchronicle snapshot
  dockchronicle diff <base-snapshot-id> <comparison-snapshot-id>
  dockchronicle bundle [--container-id <id>] [--limit 200]
  dockchronicle recording
  dockchronicle delete-recorded --confirm

All commands are read-only and print JSON. Output is share-safe by default;
pass --internal for authorized local diagnostics that retain full identifiers
and host paths.`;

function option(args: string[], name: string): string | undefined {
  const index = args.indexOf(name);
  return index >= 0 ? args[index + 1] : undefined;
}

function hasOption(args: string[], name: string): boolean {
  return args.includes(name);
}

function positiveNumber(value: string | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed <= 0)
    throw new Error(`${value} must be a positive integer`);
  return parsed;
}

function print(value: unknown): void {
  process.stdout.write(JSON.stringify(value, null, 2) + '\n');
}

async function main(): Promise<void> {
  let args = process.argv.slice(2);
  const command = args.shift();
  if (!command || command === '--help' || command === '-h') {
    process.stdout.write(usage + '\n');
    return;
  }
  const internal = args.includes('--internal');
  args = args.filter((arg) => arg !== '--internal');

  const config = loadConfig();
  const engine = createDockerodeEngine(resolveDockerOptions(config));
  await engine.ping();
  const journal = config.storage.recordEvents
    ? new DockChronicleJournal(config.storage)
    : undefined;

  try {
    switch (command) {
      case 'overview': {
        const environment = await collectEnvironment(engine);
        print({
          environment: internal ? environment : (redactForShare(environment) as typeof environment),
          securityProfile: config.securityProfile,
          endpoint: internal ? config.endpoint : redactEndpointForShare(config.endpoint),
        });
        break;
      }
      case 'list': {
        const containers = await listContainers(engine, { all: hasOption(args, '--all') });
        print(
          internal
            ? containers
            : containers.map((container) => redactContainerSummaryForShare(container))
        );
        break;
      }
      case 'logs': {
        const valueOptions = new Set(['--tail', '--since', '--max-lines', '--max-bytes']);
        let previousOption = false;
        const containerId = args.find((arg) => {
          if (arg.startsWith('--')) {
            previousOption = valueOptions.has(arg);
            return false;
          }
          if (previousOption) {
            previousOption = false;
            return false;
          }
          return true;
        });
        if (!containerId) throw new Error('container-id is required');
        print(
          redactForShare(
            await collectContainerLogs(engine, containerId, {
              tail: Math.min(positiveNumber(option(args, '--tail'), 100), 10000),
              since: option(args, '--since'),
              maxLines: Math.min(
                positiveNumber(option(args, '--max-lines'), config.bounds.maxLogLines),
                config.bounds.maxLogLines
              ),
              maxBytes: Math.min(
                positiveNumber(option(args, '--max-bytes'), config.bounds.maxLogBytes),
                config.bounds.maxLogBytes
              ),
            })
          )
        );
        break;
      }
      case 'incident': {
        const containerId = args[0];
        if (!containerId) throw new Error('container-id is required');
        const inspection = await inspectContainer(engine, containerId);
        const eventCollection = await collectRecentEvents(engine, {
          limit: config.bounds.maxEventLines,
        });
        journal?.recordEvents(eventCollection, inspection.id);
        const events = filterEventsForContainer(eventCollection.events, inspection.id);
        const now = new Date().toISOString();
        const evidence = [
          makeEvidenceRecord(
            `docker:container:inspect:${inspection.id}`,
            {
              state: inspection.state,
              restart_count: inspection.restart_count,
            },
            {
              objectId: inspection.id,
              redactionStatus: 'redacted',
              collectionStatus: 'complete',
              limitations: [
                'Normalized inspection fields only; raw Docker inspect payload omitted.',
              ],
            }
          ),
          makeEvidenceRecord(
            `docker:events:${inspection.id}`,
            { event_count: events.length },
            {
              objectId: inspection.id,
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
        const findings = runDiagnosticRules(
          {
            containerId,
            containerName: inspection.name,
            now,
            inspectionEvidenceId: evidence[0].evidence_id,
            eventEvidenceId: evidence[1].evidence_id,
          },
          inspection,
          events
        );
        const report = {
          container_id: inspection.id,
          container_name: inspection.name,
          title: `Incident investigation: ${containerId}`,
          summary:
            findings.length === 0
              ? 'No diagnostic rules matched.'
              : `${findings.length} finding(s) detected.`,
          generated_at: now,
          findings,
          evidence,
          event_collection: eventCollection,
        };
        print(internal ? report : redactIncidentReportForShare(report, inspection.id));
        break;
      }
      case 'topology': {
        const containers = await listContainers(engine, { all: hasOption(args, '--all') });
        const topology = await collectTopology(engine, containers);
        print(internal ? topology : redactTopologyForShare(topology));
        break;
      }
      case 'audit': {
        const containers = await listContainers(engine, { all: hasOption(args, '--all') });
        const inspections = [];
        const skippedContainers: Array<{ container_id: string; reason: string }> = [];
        for (const container of containers) {
          try {
            inspections.push({ inspection: await inspectContainer(engine, container.id) });
          } catch (error) {
            skippedContainers.push({
              container_id: container.id,
              reason:
                error instanceof Error
                  ? error.message.slice(0, 256)
                  : 'Container inspection failed',
            });
          }
        }
        const findings = auditContainerSecurity(inspections);
        const coverage =
          skippedContainers.length === 0
            ? 'complete'
            : inspections.length === 0
              ? 'unavailable'
              : 'partial';
        const visibleFindings = internal
          ? findings
          : (redactSecurityFindingsForShare(findings) as typeof findings);
        const visibleSkipped = internal
          ? skippedContainers
          : skippedContainers.map((entry) => ({
              ...entry,
              container_id: redactContainerId(entry.container_id),
            }));
        print({
          containers_scanned: inspections.length,
          containers_skipped: visibleSkipped,
          coverage,
          count: visibleFindings.length,
          findings: visibleFindings,
        });
        break;
      }
      case 'snapshot': {
        if (!journal) throw new Error('Recording is disabled. Set DOCKCHRONICLE_RECORD_EVENTS=1.');
        const containers = await listContainers(engine, { all: true });
        const snapshot = journal.captureSnapshot({
          environment: await collectEnvironment(engine),
          containers,
          topology: await collectTopology(engine, containers),
          captured_without_logs: true,
          captured_without_environment_values: true,
        });
        print(internal ? snapshot : redactSnapshotForShare(snapshot));
        break;
      }
      case 'diff': {
        if (!journal) throw new Error('Recording is disabled. Set DOCKCHRONICLE_RECORD_EVENTS=1.');
        const baseSnapshotId = args[0];
        const comparisonSnapshotId = args[1];
        if (!baseSnapshotId || !comparisonSnapshotId) {
          throw new Error('base-snapshot-id and comparison-snapshot-id are required');
        }
        const diff = internal
          ? journal.compareSnapshots(baseSnapshotId, comparisonSnapshotId)
          : journal.compareSnapshots(baseSnapshotId, comparisonSnapshotId, { share: true });
        if (!diff) throw new Error('One or both snapshot IDs were not found');
        print(diff);
        break;
      }
      case 'bundle': {
        if (!journal) throw new Error('Recording is disabled. Set DOCKCHRONICLE_RECORD_EVENTS=1.');
        const containerId = option(args, '--container-id');
        const limit = positiveNumber(option(args, '--limit'), 200);
        const bundle = {
          exported_at: new Date().toISOString(),
          status: journal.status(),
          events: journal.getEvents(containerId, limit),
          snapshots: journal.listSnapshots(20),
        };
        print(internal ? bundle : redactDiagnosticBundleForShare(bundle));
        break;
      }
      case 'recording': {
        if (journal) {
          print(internal ? journal.status() : redactRecordingStatusForShare(journal.status()));
          break;
        }
        print({
          enabled: false,
          event_count: 0,
          snapshot_count: 0,
          gap_count: 0,
          integrity: 'ok',
          db_bytes: 0,
          max_db_bytes: config.storage.maxDbBytes,
          retention_days: config.storage.retentionDays,
        });
        break;
      }
      case 'delete-recorded':
        if (!journal) throw new Error('Recording is disabled. Set DOCKCHRONICLE_RECORD_EVENTS=1.');
        if (!hasOption(args, '--confirm')) {
          throw new Error('Pass --confirm to delete recorded data');
        }
        journal.deleteAll();
        print({ deleted: true });
        break;
      default:
        throw new Error(`Unknown command: ${command}\n\n${usage}`);
    }
  } finally {
    journal?.close();
    await engine.close();
  }
}

main().catch((error) => {
  process.stderr.write(
    `[dockchronicle] ${error instanceof Error ? error.message : String(error)}\n`
  );
  process.exitCode = 1;
});
