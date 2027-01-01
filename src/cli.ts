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

const usage = `dockchronicle - Local-first Docker runtime intelligence

Usage:
  dockchronicle overview
  dockchronicle list [--all]
  dockchronicle logs <container-id> [--tail 100] [--since <time>] [--max-lines 200] [--max-bytes 65536]
  dockchronicle incident <container-id>
  dockchronicle topology [--all]
  dockchronicle audit [--all]

All commands are read-only and print JSON.`;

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
  const args = process.argv.slice(2);
  const command = args.shift();
  if (!command || command === '--help' || command === '-h') {
    process.stdout.write(usage + '\n');
    return;
  }

  const config = loadConfig();
  const engine = createDockerodeEngine(resolveDockerOptions(config));
  await engine.ping();

  try {
    switch (command) {
      case 'overview':
        print({
          environment: await collectEnvironment(engine),
          securityProfile: config.securityProfile,
          endpoint: config.endpoint,
        });
        break;
      case 'list':
        print(await listContainers(engine, { all: hasOption(args, '--all') }));
        break;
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
        );
        break;
      }
      case 'incident': {
        const containerId = args[0];
        if (!containerId) throw new Error('container-id is required');
        const inspection = await inspectContainer(engine, containerId);
        const events = filterEventsForContainer(
          await collectRecentEvents(engine, {
            limit: config.bounds.maxEventLines,
          }),
          inspection.id
        );
        const now = new Date().toISOString();
        const evidence = [
          makeEvidenceRecord(`docker:container:inspect:${inspection.id}`, {
            state: inspection.state,
            restart_count: inspection.restart_count,
          }),
          makeEvidenceRecord(`docker:events:${inspection.id}`, { event_count: events.length }),
        ];
        const findings = runDiagnosticRules(
          { containerId, containerName: inspection.name, now },
          inspection,
          events
        );
        for (const finding of findings) {
          finding.evidence_ids = evidence.map((record) => record.evidence_id);
        }
        print({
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
        });
        break;
      }
      case 'topology':
        print(
          await collectTopology(
            engine,
            await listContainers(engine, { all: hasOption(args, '--all') })
          )
        );
        break;
      case 'audit': {
        const containers = await listContainers(engine, { all: hasOption(args, '--all') });
        const inspections = [];
        for (const container of containers) {
          try {
            inspections.push({ inspection: await inspectContainer(engine, container.id) });
          } catch {
            // Continue with containers that can be inspected.
          }
        }
        const findings = auditContainerSecurity(inspections);
        print({
          containers_scanned: inspections.length,
          count: findings.length,
          findings,
        });
        break;
      }
      default:
        throw new Error(`Unknown command: ${command}\n\n${usage}`);
    }
  } finally {
    await engine.close();
  }
}

main().catch((error) => {
  process.stderr.write(
    `[dockchronicle] ${error instanceof Error ? error.message : String(error)}\n`
  );
  process.exitCode = 1;
});
