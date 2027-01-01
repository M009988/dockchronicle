import { isIP } from 'node:net';

import { isSecretEnvName, redactCredentials, redactSensitivePath } from './redaction.js';

export const SHARE_REDACTION_WARNING =
  'Diagnostic bundles may contain sensitive infrastructure metadata. This export is sanitized for sharing ' +
  '(credentials, personal home directories, sensitive path components, network identifiers, and full ' +
  'container identifiers are redacted or shortened), but Docker versions, network names, port mappings, ' +
  'image references, topology, and other non-secret runtime details can still reveal infrastructure ' +
  'information. Review before external distribution.';

const DOCKER_ID_RE = /^[a-f0-9]{12,64}$/;
const DOCKER_NETWORK_ID_RE = /^[a-f0-9]{64}$/;
const MAC_RE = /^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$/;
const PRESERVED_IPV4 = new Set(['0.0.0.0', '127.0.0.1']);
const PRESERVED_IPV6 = new Set(['::', '::1']);

function isDockerId(value: string): boolean {
  return DOCKER_ID_RE.test(value);
}

function shortenDockerId(value: string): string {
  return isDockerId(value) ? value.slice(0, 12) : value;
}

export function redactContainerId(value: string): string {
  return shortenDockerId(value);
}

export function redactIpForShare(value: string): string {
  const trimmed = value.trim();
  if (MAC_RE.test(trimmed)) return '<redacted-mac>';
  const version = isIP(trimmed);
  if (version !== 0) {
    if (
      (version === 4 && PRESERVED_IPV4.has(trimmed)) ||
      (version === 6 && PRESERVED_IPV6.has(trimmed))
    ) {
      return trimmed;
    }
    return '<redacted-ip>';
  }
  return value;
}

export function redactForShare(value: unknown, depth = 0): unknown {
  if (depth > 32) return '[TRUNCATED]';
  if (typeof value === 'string') return redactCredentials(redactSensitivePath(value));
  if (Array.isArray(value)) return value.map((item) => redactForShare(item, depth + 1));
  if (value instanceof Date) return value.toISOString();
  if (value && typeof value === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      result[key] = isSecretEnvName(key) ? '[REDACTED]' : redactForShare(entry, depth + 1);
    }
    return result;
  }
  return value;
}

function redactLabelMap(labels: unknown): unknown {
  if (!labels || typeof labels !== 'object' || Array.isArray(labels)) return redactForShare(labels);
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(labels as Record<string, unknown>)) {
    result[key] = isSecretEnvName(key)
      ? '[REDACTED]'
      : redactCredentials(redactSensitivePath(String(value)));
  }
  return result;
}

function redactEnvList(env: unknown): unknown {
  if (!Array.isArray(env)) return redactForShare(env);
  return env.map((entry) => {
    if (typeof entry !== 'string') return redactForShare(entry) as string;
    const index = entry.indexOf('=');
    if (index === -1) return `${redactCredentials(redactSensitivePath(entry))}=[REDACTED]`;
    return `${entry.slice(0, index)}=[REDACTED]`;
  });
}

function redactMountForShare(mount: unknown): unknown {
  if (!mount || typeof mount !== 'object') return redactForShare(mount);
  if (Array.isArray(mount)) return mount.map(redactMountForShare);
  const source = mount as Record<string, unknown>;
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    const lower = key.toLowerCase();
    if (lower === 'source' || lower === 'destination') {
      result[key] = redactSensitivePath(String(value));
    } else {
      result[key] = redactForShare(value);
    }
  }
  return result;
}

function redactConfigForShare(config: unknown): unknown {
  if (!config || typeof config !== 'object') return redactForShare(config);
  if (Array.isArray(config)) return config.map(redactConfigForShare);
  const source = config as Record<string, unknown>;
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    const lower = key.toLowerCase();
    if (lower === 'labels') result[key] = redactLabelMap(value);
    else if (lower === 'env') result[key] = redactEnvList(value);
    else if (lower === 'test') {
      result[key] = Array.isArray(value)
        ? value.map((item) => redactForShare(item))
        : redactForShare(value);
    } else {
      result[key] = redactForShare(value);
    }
  }
  return result;
}

function redactHostConfigForShare(hostConfig: unknown): unknown {
  if (!hostConfig || typeof hostConfig !== 'object') return redactForShare(hostConfig);
  if (Array.isArray(hostConfig)) return hostConfig.map(redactHostConfigForShare);
  const source = hostConfig as Record<string, unknown>;
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    const lower = key.toLowerCase();
    if (lower === 'binds') {
      result[key] = Array.isArray(value)
        ? value.map((entry) => redactForShare(entry))
        : redactForShare(value);
    } else {
      result[key] = redactForShare(value);
    }
  }
  return result;
}

export function redactInspectionForShare(inspection: unknown): unknown {
  if (!inspection || typeof inspection !== 'object') return redactForShare(inspection);
  if (Array.isArray(inspection)) return inspection.map(redactInspectionForShare);
  const source = inspection as Record<string, unknown>;
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    const lower = key.toLowerCase();
    if (lower === 'id') result[key] = shortenDockerId(String(value));
    else if (lower === 'mounts') {
      result[key] = Array.isArray(value) ? value.map(redactMountForShare) : redactForShare(value);
    } else if (lower === 'config') result[key] = redactConfigForShare(value);
    else if (lower === 'host_config') result[key] = redactHostConfigForShare(value);
    else if (lower === 'network_settings') {
      result[key] = redactNetworkSettingsForShare(value);
    } else {
      result[key] = redactForShare(value);
    }
  }
  return result;
}

function redactPortSummary(port: unknown): unknown {
  if (!port || typeof port !== 'object') return redactForShare(port);
  if (Array.isArray(port)) return port.map(redactPortSummary);
  const source = port as Record<string, unknown>;
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    result[key] =
      key.toLowerCase() === 'ip' ? redactIpForShare(String(value)) : redactForShare(value);
  }
  return result;
}

export function redactContainerSummaryForShare(summary: unknown): unknown {
  if (!summary || typeof summary !== 'object') return redactForShare(summary);
  if (Array.isArray(summary)) return summary.map(redactContainerSummaryForShare);
  const source = summary as Record<string, unknown>;
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    const lower = key.toLowerCase();
    if (lower === 'id') result[key] = shortenDockerId(String(value));
    else if (lower === 'mounts') {
      result[key] = Array.isArray(value) ? value.map(redactMountForShare) : redactForShare(value);
    } else if (lower === 'ports') {
      result[key] = Array.isArray(value) ? value.map(redactPortSummary) : redactForShare(value);
    } else if (lower === 'image') result[key] = redactCredentials(String(value));
    else result[key] = redactForShare(value);
  }
  return result;
}

function redactNetworkValue(value: unknown): unknown {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (isIP(trimmed) !== 0 || MAC_RE.test(trimmed)) return redactIpForShare(value);
    return redactForShare(value);
  }
  if (Array.isArray(value)) return value.map(redactNetworkValue);
  if (value && typeof value === 'object') return redactNetworkEndpoint(value);
  return value;
}

function redactNetworkEndpoint(endpoint: unknown): unknown {
  if (!endpoint || typeof endpoint !== 'object') return redactForShare(endpoint);
  if (Array.isArray(endpoint)) return endpoint.map(redactNetworkEndpoint);
  const source = endpoint as Record<string, unknown>;
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    const lower = key.toLowerCase();
    if (
      [
        'ipaddress',
        'globalipv4address',
        'globalipv6address',
        'ipv6gateway',
        'networkipv6gateway',
        'gateway',
        'macaddress',
        'endpointid',
        'networkid',
        'sandboxid',
      ].includes(lower)
    ) {
      result[key] = '<redacted>';
    } else if (['aliases', 'dnsnames', 'links'].includes(lower)) {
      result[key] = Array.isArray(value) ? value.map(() => '<redacted>') : '<redacted>';
    } else if (lower === 'ports') {
      result[key] = redactPortBindings(value);
    } else if (lower === 'interfaces') {
      result[key] = Array.isArray(value) ? value.map(redactNetworkEndpoint) : '<redacted>';
    } else if (lower === 'containers' || lower === 'services') {
      result[key] = '<redacted>';
    } else {
      result[key] = redactNetworkValue(value);
    }
  }
  return result;
}

function redactPortBindings(ports: unknown): unknown {
  if (Array.isArray(ports)) return ports.map(redactPortBinding);
  if (ports && typeof ports === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(ports as Record<string, unknown>)) {
      result[key] = redactPortBindings(value);
    }
    return result;
  }
  return redactForShare(ports);
}

function redactPortBinding(binding: unknown): unknown {
  if (!binding || typeof binding !== 'object') return redactForShare(binding);
  if (Array.isArray(binding)) return binding.map(redactPortBinding);
  const source = binding as Record<string, unknown>;
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    if (key.toLowerCase() === 'hostip') result[key] = redactIpForShare(String(value));
    else if (key.toLowerCase() === 'hostport') result[key] = value;
    else result[key] = redactForShare(value);
  }
  return result;
}

function redactNetworkEndpoints(networks: unknown): unknown {
  if (!networks || typeof networks !== 'object') return redactForShare(networks);
  if (Array.isArray(networks)) return networks.map(redactNetworkEndpoint);
  const result: Record<string, unknown> = {};
  for (const [name, endpoint] of Object.entries(networks as Record<string, unknown>)) {
    result[name] = redactNetworkEndpoint(endpoint);
  }
  return result;
}

export function redactNetworkSettingsForShare(networkSettings: unknown): unknown {
  if (!networkSettings || typeof networkSettings !== 'object') {
    return redactForShare(networkSettings);
  }
  if (Array.isArray(networkSettings)) return networkSettings.map(redactNetworkSettingsForShare);
  const source = networkSettings as Record<string, unknown>;
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    const lower = key.toLowerCase();
    if (lower === 'networks') result[key] = redactNetworkEndpoints(value);
    else if (lower === 'ports') result[key] = redactPortBindings(value);
    else if (
      [
        'ipaddress',
        'globalipv4address',
        'globalipv6address',
        'ipv6gateway',
        'networkipv6gateway',
        'gateway',
        'macaddress',
        'endpointid',
        'networkid',
        'sandboxid',
        'linklocalipv6address',
      ].includes(lower)
    ) {
      result[key] = '<redacted>';
    } else {
      result[key] = redactNetworkValue(value);
    }
  }
  return result;
}

function redactHostId(id: string): string {
  const match = /^host:(.+):(\d+)$/.exec(id);
  if (match) return `host:${redactIpForShare(match[1] ?? '')}:${match[2] ?? ''}`;
  return redactIpForShare(id);
}

function redactHostLabel(label: string): string {
  const match = /^(.+):(\d+)$/.exec(label);
  if (match) return `${redactIpForShare(match[1] ?? '')}:${match[2] ?? ''}`;
  return redactIpForShare(label);
}

function redactTopologyNode(node: unknown): unknown {
  if (!node || typeof node !== 'object') return redactForShare(node);
  if (Array.isArray(node)) return node.map(redactTopologyNode);
  const source = node as Record<string, unknown>;
  const result: Record<string, unknown> = { ...source };
  const type = String(source.type ?? '');
  if (typeof source.id === 'string') {
    if (type === 'container') result.id = shortenDockerId(source.id);
    else if (type === 'network') {
      result.id = DOCKER_NETWORK_ID_RE.test(source.id) ? '<redacted-network-id>' : source.id;
    } else if (type === 'host') result.id = redactHostId(source.id);
    else if (type === 'volume') result.id = redactSensitivePath(source.id) as string;
    else if (type === 'image') result.id = redactCredentials(source.id) as string;
  }
  if (typeof source.label === 'string') {
    if (type === 'host') result.label = redactHostLabel(source.label) as string;
    else if (type === 'image') result.label = redactCredentials(source.label) as string;
    else if (type === 'volume') result.label = redactSensitivePath(source.label) as string;
    else result.label = redactForShare(source.label) as string;
  }
  if (source.metadata && typeof source.metadata === 'object') {
    result.metadata = redactForShare(source.metadata);
  }
  return result;
}

function redactTopologyEndpoint(value: string): string {
  if (/^host:.+:\d+$/.test(value)) return redactHostId(value);
  if (DOCKER_NETWORK_ID_RE.test(value)) return '<redacted-network-id>';
  return shortenDockerId(value);
}

export function redactTopologyForShare(topology: unknown): unknown {
  if (!topology || typeof topology !== 'object') return redactForShare(topology);
  if (Array.isArray(topology)) return topology.map(redactTopologyForShare);
  const source = topology as Record<string, unknown>;
  const nodes = Array.isArray(source.nodes) ? source.nodes : [];
  const edges = Array.isArray(source.edges) ? source.edges : [];
  const idMap = new Map<string, string>();
  const redactedNodes = nodes.map((node) => {
    const redacted = redactTopologyNode(node);
    if (
      node &&
      typeof node === 'object' &&
      'id' in node &&
      redacted &&
      typeof redacted === 'object'
    ) {
      idMap.set(
        String((node as Record<string, unknown>).id),
        String((redacted as Record<string, unknown>).id)
      );
    }
    return redacted;
  });
  const redactedEdges = edges.map((edge) => {
    if (!edge || typeof edge !== 'object') return redactForShare(edge);
    const sourceEdge = edge as Record<string, unknown>;
    const result: Record<string, unknown> = { ...sourceEdge };
    for (const key of ['source', 'target']) {
      const value = sourceEdge[key];
      if (typeof value === 'string') {
        result[key] = idMap.get(value) ?? redactTopologyEndpoint(value);
      }
    }
    return result;
  });
  const result: Record<string, unknown> = { ...source, nodes: redactedNodes, edges: redactedEdges };
  if (Array.isArray(source.containers_skipped)) {
    result.containers_skipped = source.containers_skipped.map((entry) => {
      if (!entry || typeof entry !== 'object') return redactForShare(entry);
      const item = entry as Record<string, unknown>;
      return {
        ...item,
        container_id:
          typeof item.container_id === 'string'
            ? shortenDockerId(item.container_id)
            : item.container_id,
      };
    });
  }
  return result;
}

export function redactSecurityFindingsForShare(findings: unknown): unknown {
  if (!Array.isArray(findings)) return redactForShare(findings);
  return findings.map((finding) => {
    if (!finding || typeof finding !== 'object') return redactForShare(finding);
    const source = finding as Record<string, unknown>;
    const result: Record<string, unknown> = { ...source };
    for (const key of ['rule', 'severity', 'evidence', 'explanation', 'remediation']) {
      if (typeof source[key] === 'string') result[key] = redactForShare(source[key]) as string;
    }
    return result;
  });
}

export function redactRecordingStatusForShare(status: unknown): unknown {
  if (!status || typeof status !== 'object') return redactForShare(status);
  if (Array.isArray(status)) return status.map(redactRecordingStatusForShare);
  const source = status as Record<string, unknown>;
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    if (key === 'db_path') continue;
    result[key] = redactForShare(value);
  }
  return result;
}

export function redactEventForShare(event: unknown): unknown {
  if (!event || typeof event !== 'object') return redactForShare(event);
  if (Array.isArray(event)) return event.map(redactEventForShare);
  const source = event as Record<string, unknown>;
  const result: Record<string, unknown> = { ...source };
  if (source.actor && typeof source.actor === 'object') {
    const actor = source.actor as Record<string, unknown>;
    result.actor = {
      ...actor,
      id: typeof actor.id === 'string' ? shortenDockerId(actor.id) : actor.id,
      attributes: redactForShare(actor.attributes),
    };
  }
  result.attributes = redactForShare(source.attributes);
  return result;
}

export function redactSnapshotForShare(snapshot: unknown): unknown {
  if (!snapshot || typeof snapshot !== 'object') return redactForShare(snapshot);
  if (Array.isArray(snapshot)) return snapshot.map(redactSnapshotForShare);
  const source = snapshot as Record<string, unknown>;
  const result: Record<string, unknown> = { ...source };
  const payload = source.payload;
  if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
    const payloadSource = payload as Record<string, unknown>;
    const redactedPayload: Record<string, unknown> = { ...payloadSource };
    if (payloadSource.environment) {
      redactedPayload.environment = redactForShare(payloadSource.environment);
    }
    if (payloadSource.containers) {
      redactedPayload.containers = Array.isArray(payloadSource.containers)
        ? payloadSource.containers.map(redactContainerSummaryForShare)
        : redactForShare(payloadSource.containers);
    }
    if (payloadSource.topology) {
      redactedPayload.topology = redactTopologyForShare(payloadSource.topology);
    }
    result.payload = redactedPayload;
  } else {
    result.payload = redactForShare(payload);
  }
  return result;
}

export function redactSnapshotDiffForShare(diff: unknown): unknown {
  return redactForShare(diff);
}

export function redactIncidentEvidenceForShare(evidence: unknown, containerId?: string): unknown {
  if (!evidence || typeof evidence !== 'object') return redactForShare(evidence);
  if (Array.isArray(evidence))
    return evidence.map((item) => redactIncidentEvidenceForShare(item, containerId));
  const source = evidence as Record<string, unknown>;
  const result: Record<string, unknown> = { ...source };
  if (typeof source.object_id === 'string') {
    result.object_id =
      containerId && source.object_id === containerId
        ? shortenDockerId(containerId)
        : shortenDockerId(source.object_id);
  }
  if (typeof source.source === 'string' && containerId) {
    result.source = source.source.split(containerId).join(shortenDockerId(containerId));
  }
  if (source.payload !== undefined) result.payload = redactForShare(source.payload);
  return result;
}

function redactEventCollectionForShare(collection: unknown): unknown {
  if (!collection || typeof collection !== 'object') return redactForShare(collection);
  if (Array.isArray(collection)) return collection.map(redactEventCollectionForShare);
  const source = collection as Record<string, unknown>;
  const result: Record<string, unknown> = { ...source };
  if (Array.isArray(source.events)) result.events = source.events.map(redactEventForShare);
  else if (source.events !== undefined) result.events = redactForShare(source.events);
  return result;
}

export function redactIncidentReportForShare(report: unknown, containerId?: string): unknown {
  if (!report || typeof report !== 'object') return redactForShare(report);
  if (Array.isArray(report))
    return report.map((item) => redactIncidentReportForShare(item, containerId));
  const source = report as Record<string, unknown>;
  const result: Record<string, unknown> = { ...source };
  if (typeof source.container_id === 'string') {
    result.container_id =
      containerId && source.container_id === containerId
        ? shortenDockerId(containerId)
        : shortenDockerId(source.container_id);
  }
  if (typeof source.title === 'string' && containerId) {
    result.title = source.title.split(containerId).join(shortenDockerId(containerId));
  }
  if (Array.isArray(source.findings))
    result.findings = redactSecurityFindingsForShare(source.findings);
  if (Array.isArray(source.evidence)) {
    result.evidence = source.evidence.map((item) =>
      redactIncidentEvidenceForShare(item, containerId)
    );
  }
  if (source.event_collection !== undefined) {
    result.event_collection = redactEventCollectionForShare(source.event_collection);
  }
  return result;
}

export function redactEndpointForShare(endpoint: unknown): unknown {
  if (!endpoint || typeof endpoint !== 'object') return redactForShare(endpoint);
  if (Array.isArray(endpoint)) return endpoint.map(redactEndpointForShare);
  const base = redactForShare(endpoint) as Record<string, unknown>;
  const result: Record<string, unknown> = { ...base };
  const source = endpoint as Record<string, unknown>;
  if (typeof source.socketPath === 'string') {
    result.socketPath = redactSensitivePath(source.socketPath);
  }
  if (typeof source.namedPipe === 'string') {
    result.namedPipe = redactSensitivePath(source.namedPipe);
  }
  if (typeof source.host === 'string') {
    result.host = isIP(source.host) !== 0 ? redactIpForShare(source.host) : source.host;
  }
  return result;
}

export function redactDiagnosticBundleForShare(bundle: unknown): unknown {
  if (!bundle || typeof bundle !== 'object') return redactForShare(bundle);
  if (Array.isArray(bundle)) return bundle.map(redactDiagnosticBundleForShare);
  const source = bundle as Record<string, unknown>;
  const result: Record<string, unknown> = { ...source };
  if (source.status !== undefined) result.status = redactRecordingStatusForShare(source.status);
  if (Array.isArray(source.events)) result.events = source.events.map(redactEventForShare);
  else if (source.events !== undefined) result.events = redactForShare(source.events);
  if (Array.isArray(source.snapshots))
    result.snapshots = source.snapshots.map(redactSnapshotForShare);
  else if (source.snapshots !== undefined) result.snapshots = redactForShare(source.snapshots);
  result.redaction = {
    level: 'share',
    warning: SHARE_REDACTION_WARNING,
    notes: [
      'Absolute database paths are omitted.',
      'Secret-like labels/attributes and credential-like values are redacted.',
      'Personal home directories and sensitive path components are replaced.',
      'Network IPs, MACs, gateways, aliases, endpoint/network IDs, and full container IDs are redacted or shortened.',
    ],
  };
  return result;
}
