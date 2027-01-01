/**
 * Collectors — read-oriented wrappers around DockerEngine that return
 * normalized, bounded, redacted domain models.
 */

import type { DockerEngine } from '../docker/index.js';
import type {
  DockerEnvironment,
  ContainerSummary,
  ContainerInspection,
  DockerEvent,
  ResourceSample,
  LogOptions,
  LogOutput,
} from '../models/index.js';

/** Environment inventory collector. */
export async function collectEnvironment(engine: DockerEngine): Promise<DockerEnvironment> {
  return engine.info();
}

/** Container list collector. */
export async function listContainers(engine: DockerEngine, opts?: { all?: boolean }): Promise<ContainerSummary[]> {
  return engine.listContainers(opts);
}

/** Container inspection collector. */
export async function inspectContainer(engine: DockerEngine, id: string): Promise<ContainerInspection> {
  return engine.inspectContainer(id);
}

/** Container logs collector. */
export async function collectContainerLogs(engine: DockerEngine, id: string, opts?: LogOptions): Promise<LogOutput> {
  return engine.containerLogs(id, opts);
}

/** Docker events collector. */
export async function collectRecentEvents(
  engine: DockerEngine,
  opts?: { since?: string; until?: string; limit?: number },
): Promise<DockerEvent[]> {
  return engine.recentEvents(opts);
}

/** Resource sample collector. */
export async function collectResourceSample(engine: DockerEngine, id: string): Promise<ResourceSample> {
  return engine.sampleResources(id);
}