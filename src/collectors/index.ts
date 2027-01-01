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
  DockerEventCollection,
  ResourceSample,
  LogOptions,
  LogOutput,
} from '../models/index.js';

/** Environment inventory collector. */
export async function collectEnvironment(engine: DockerEngine): Promise<DockerEnvironment> {
  return engine.info();
}

/** Container list collector. */
export async function listContainers(
  engine: DockerEngine,
  opts?: { all?: boolean }
): Promise<ContainerSummary[]> {
  return engine.listContainers(opts);
}

/** Container inspection collector. */
export async function inspectContainer(
  engine: DockerEngine,
  id: string
): Promise<ContainerInspection> {
  return engine.inspectContainer(id);
}

/** Container logs collector. */
export async function collectContainerLogs(
  engine: DockerEngine,
  id: string,
  opts?: LogOptions
): Promise<LogOutput> {
  return engine.containerLogs(id, opts);
}

/** Docker events collector. */
export async function collectRecentEvents(
  engine: DockerEngine,
  opts?: { since?: string; until?: string; limit?: number }
): Promise<DockerEventCollection> {
  return engine.recentEvents(opts);
}

/** Restrict daemon-wide events to the requested container. */
export function filterEventsForContainer(
  events: DockerEvent[],
  containerId: string
): DockerEvent[] {
  return events.filter((event) => {
    const actorId = event.actor?.id;
    if (!actorId) return false;
    if (actorId === containerId) return true;
    if (actorId.length >= 12 && containerId.length >= 12) {
      return actorId.startsWith(containerId) || containerId.startsWith(actorId);
    }
    return false;
  });
}

/** Resource sample collector. */
export async function collectResourceSample(
  engine: DockerEngine,
  id: string
): Promise<ResourceSample> {
  return engine.sampleResources(id);
}
