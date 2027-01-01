/**
 * Runtime topology collector.
 *
 * Builds a typed relationship graph from container inspection data:
 * container→image, container→network, container→volume, container→published
 * port. Every edge states exactly what was observed; no application
 * dependencies are inferred from network membership.
 */

import type { DockerEngine } from '../docker/index.js';
import type {
  ContainerInspection,
  RuntimeNode,
  RuntimeEdge,
  RuntimeTopology,
  ContainerSummary,
} from '../models/index.js';

function node(
  id: string,
  type: 'container' | 'image' | 'network' | 'volume' | 'compose' | 'port' | 'host',
  label: string
): RuntimeNode {
  return { id, type, label };
}

export async function collectTopology(
  engine: DockerEngine,
  containers: ContainerSummary[]
): Promise<RuntimeTopology> {
  const nodes: RuntimeNode[] = [];
  const edges: RuntimeEdge[] = [];
  const seenNodes = new Set<string>();

  function addNode(n: RuntimeNode) {
    if (!seenNodes.has(n.id)) {
      seenNodes.add(n.id);
      nodes.push(n);
    }
  }

  function addEdge(source: string, target: string, relationship: string, observedVia: string) {
    edges.push({ source, target, relationship, observed_via: observedVia });
  }

  const inspections = new Map<string, ContainerInspection>();
  const skippedContainers: Array<{ container_id: string; reason: string }> = [];
  const concurrency = 8;
  for (let index = 0; index < containers.length; index += concurrency) {
    const batch = containers.slice(index, index + concurrency);
    await Promise.all(
      batch.map(async (container) => {
        try {
          inspections.set(container.id, await engine.inspectContainer(container.id));
        } catch (error) {
          skippedContainers.push({
            container_id: container.id,
            reason:
              error instanceof Error ? error.message.slice(0, 256) : 'Container inspection failed',
          });
        }
      })
    );
  }

  for (const c of containers) {
    addNode(node(c.id, 'container', c.short_id || c.id));
    addNode(node(c.image, 'image', c.image));
    addEdge(c.id, c.image, 'container-uses-image', 'docker:container:list');

    const insp = inspections.get(c.id);
    if (!insp) continue;

    // container→network relationships (observed via NetworkSettings.Networks)
    const nets = insp.network_settings?.networks;
    if (nets && typeof nets === 'object') {
      for (const [netName, netInfo] of Object.entries(nets)) {
        const network = netInfo as { NetworkID?: string } | undefined;
        const netId = network?.NetworkID ?? netName;
        addNode(node(netId, 'network', netName));
        addEdge(c.id, netId, 'container-member-of-network', 'docker:container:inspect');
      }
    }

    // container→mount relationships (observed via normalized top-level Mounts / binds)
    const mounts = insp.mounts ?? [];
    for (const mount of mounts) {
      const source =
        mount.type === 'volume' ? (mount.name ?? mount.source) : mount.source || mount.destination;
      if (!source) continue;
      addNode(node(source, mount.type === 'volume' ? 'volume' : 'volume', source));
      addEdge(c.id, source, `container-mounts-${mount.type}`, 'docker:container:inspect');
    }

    // container→published port (observed via NetworkSettings.Ports)
    const ports = insp.network_settings?.ports;
    if (ports && typeof ports === 'object') {
      for (const [portSpec, bindings] of Object.entries(ports)) {
        if (!bindings || !Array.isArray(bindings)) continue;
        const portId = `port:${portSpec}`;
        addNode(node(portId, 'port', portSpec));
        addEdge(c.id, portId, 'container-publishes-port', 'docker:container:inspect');
        for (const b of bindings as Array<{ HostIp?: string; HostPort?: string }>) {
          const host = b.HostIp ?? '0.0.0.0';
          const hostPort = b.HostPort;
          const hostId = `host:${host}:${hostPort}`;
          addNode(node(hostId, 'host', `${host}:${hostPort}`));
          addEdge(portId, hostId, 'port-bound-to-host', 'docker:container:inspect');
        }
      }
    }

    // Compose project/service from labels (observed, not inferred)
    const labels = insp.config?.labels;
    if (labels && typeof labels === 'object') {
      const project = labels['com.docker.compose.project'];
      const service = labels['com.docker.compose.service'];
      if (project) {
        addNode(node(`compose:${project}`, 'compose', project));
        addEdge(
          c.id,
          `compose:${project}`,
          'container-member-of-compose-project',
          'docker:container:inspect'
        );
      }
      if (service) {
        const serviceId = `compose-service:${service}`;
        addNode(node(serviceId, 'compose', service));
        addEdge(
          c.id,
          serviceId,
          'container-implements-compose-service',
          'docker:container:inspect'
        );
      }
    }
  }

  const coverage =
    skippedContainers.length === 0
      ? 'complete'
      : inspections.size === 0
        ? 'unavailable'
        : 'partial';
  skippedContainers.sort((left, right) => left.container_id.localeCompare(right.container_id));
  return {
    nodes,
    edges,
    coverage,
    containers_scanned: inspections.size,
    containers_skipped: skippedContainers,
  };
}
