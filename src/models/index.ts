/**
 * Normalized domain models for DockChronicle.
 *
 * Every model is defined once with a Zod v4 schema (runtime validation) and a
 * derived TypeScript type. These models are the contract between the Docker
 * adapter, collectors, storage, analysis engine, and MCP/CLI adapters.
 */

import * as z from 'zod/v4';

// ---------------------------------------------------------------------------
// Shared enumerations
// ---------------------------------------------------------------------------

export const SeveritySchema = z.enum(['info', 'low', 'medium', 'high', 'critical']);
export type Severity = z.infer<typeof SeveritySchema>;

export const ConfidenceSchema = z.enum(['confirmed', 'likely', 'possible', 'unknown']);
export type Confidence = z.infer<typeof ConfidenceSchema>;

export const EntityTypeSchema = z.enum([
  'container',
  'image',
  'network',
  'volume',
  'compose',
  'port',
  'host',
]);
export type EntityType = z.infer<typeof EntityTypeSchema>;

// ---------------------------------------------------------------------------
// Evidence record
// ---------------------------------------------------------------------------

export const EvidenceRecordSchema = z.object({
  evidence_id: z.string().uuid(),
  source: z.string(), // e.g. 'docker:info', 'docker:container:inspect', 'docker:events'
  timestamp: z.string().datetime({ offset: true }),
  payload: z.unknown(), // redacted, allowlisted payload
  retention_tag: z.string().optional(),
  object_id: z.string().optional(),
  redaction_status: z.enum(['none', 'redacted', 'sanitized']).optional(),
  collection_status: z.enum(['complete', 'partial', 'failed', 'unavailable']).optional(),
  limitations: z.array(z.string()).optional(),
});
export type EvidenceRecord = z.infer<typeof EvidenceRecordSchema>;

export function makeEvidenceRecord(
  source: string,
  payload: unknown,
  metadata?: {
    objectId?: string;
    redactionStatus?: EvidenceRecord['redaction_status'];
    collectionStatus?: EvidenceRecord['collection_status'];
    limitations?: string[];
  }
): EvidenceRecord {
  return {
    evidence_id: crypto.randomUUID(),
    source,
    timestamp: new Date().toISOString(),
    payload,
    object_id: metadata?.objectId,
    redaction_status: metadata?.redactionStatus,
    collection_status: metadata?.collectionStatus,
    limitations: metadata?.limitations,
  };
}

// ---------------------------------------------------------------------------
// Docker environment
// ---------------------------------------------------------------------------

export const DockerEnvironmentSchema = z.object({
  server_version: z.string(),
  api_version: z.string(),
  os: z.string(),
  arch: z.string(),
  storage_driver: z.string(),
  logging_driver: z.string(),
  security_options: z.array(z.string()),
  docker_root_dir: z.string(),
  kernel_version: z.string().optional(),
});
export type DockerEnvironment = z.infer<typeof DockerEnvironmentSchema>;

// ---------------------------------------------------------------------------
// Container summary
// ---------------------------------------------------------------------------

export const PortMappingSchema = z.object({
  private_port: z.number(),
  public_port: z.number().optional(),
  type: z.enum(['tcp', 'udp']),
  ip: z.string().optional(),
});
export type PortMapping = z.infer<typeof PortMappingSchema>;

export const MountSummarySchema = z.object({
  source: z.string(),
  destination: z.string(),
  mode: z.string(),
  rw: z.boolean(),
});
export type MountSummary = z.infer<typeof MountSummarySchema>;

export const DockerMountSchema = z.object({
  type: z.enum(['bind', 'volume', 'tmpfs', 'npipe', 'cluster', 'image']),
  source: z.string(),
  destination: z.string(),
  read_write: z.boolean(),
  read_only: z.boolean(),
  mode: z.string().optional(),
  propagation: z.string().optional(),
  name: z.string().optional(),
  driver: z.string().optional(),
  consistency: z.string().optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});
export type DockerMount = z.infer<typeof DockerMountSchema>;

export const ContainerSummarySchema = z.object({
  id: z.string(),
  short_id: z.string(),
  names: z.array(z.string()),
  image: z.string(),
  image_id: z.string().optional(),
  state: z.string(),
  status: z.string(),
  created: z.string().datetime({ offset: true }).optional(),
  ports: z.array(PortMappingSchema),
  mounts: z.array(MountSummarySchema),
});
export type ContainerSummary = z.infer<typeof ContainerSummarySchema>;

// ---------------------------------------------------------------------------
// Container inspection (normalized, secrets redacted)
// ---------------------------------------------------------------------------

export const ContainerInspectionSchema = z.object({
  id: z.string(),
  name: z.string(),
  image: z.string(),
  image_id: z.string().optional(),
  state: z.object({
    status: z.string(),
    running: z.boolean(),
    paused: z.boolean(),
    restarting: z.boolean(),
    oom_killed: z.boolean().optional(),
    dead: z.boolean().optional(),
    exit_code: z.number().optional(),
    finished_at: z.string().optional(),
    started_at: z.string().optional(),
  }),
  restart_count: z.number().optional(),
  mounts: z.array(DockerMountSchema).optional(),
  host_config: z
    .object({
      restart_policy: z
        .object({ name: z.string(), maximum_retry_count: z.number().optional() })
        .optional(),
      network_mode: z.string().optional(),
      pid_mode: z.string().optional(),
      ipc_mode: z.string().optional(),
      privileged: z.boolean().optional(),
      readonly_rootfs: z.boolean().optional(),
      cpu_period: z.number().optional(),
      cpu_quota: z.number().optional(),
      memory: z.number().optional(),
      memory_swap: z.number().optional(),
      cap_add: z.array(z.string()).optional(),
      cap_drop: z.array(z.string()).optional(),
      devices: z.array(z.unknown()).optional(),
      binds: z.array(z.string()).optional(),
      security_opt: z.array(z.string()).optional(),
      pids_limit: z.number().optional(),
      uts_mode: z.string().optional(),
      cgroupns_mode: z.string().optional(),
      userns_mode: z.string().optional(),
      nano_cpus: z.number().optional(),
    })
    .optional(),
  config: z
    .object({
      hostname: z.string().optional(),
      user: z.string().optional(),
      env: z.array(z.string()).optional(),
      labels: z.record(z.string(), z.string()).optional(),
      healthcheck: z
        .object({
          test: z.array(z.string()).optional(),
          interval: z.number().optional(),
          timeout: z.number().optional(),
          retries: z.number().optional(),
          start_period: z.number().optional(),
        })
        .optional(),
    })
    .optional(),
  network_settings: z
    .object({
      networks: z.record(z.string(), z.any()).optional(),
      ports: z.record(z.string(), z.any()).optional(),
    })
    .optional(),
});
export type ContainerInspection = z.infer<typeof ContainerInspectionSchema>;

// ---------------------------------------------------------------------------
// Docker event
// ---------------------------------------------------------------------------

export const DockerEventSchema = z.object({
  id: z.string().uuid().optional(), // synthesized when not present in raw event
  type: z.string(),
  action: z.string(),
  actor: z
    .object({
      id: z.string(),
      attributes: z.record(z.string(), z.string()).optional(),
    })
    .optional(),
  time: z.string().datetime({ offset: true }).optional(),
  time_nano: z.number().optional(),
  attributes: z.record(z.string(), z.string()),
});
export type DockerEvent = z.infer<typeof DockerEventSchema>;

export const DockerEventCollectionSchema = z.object({
  events: z.array(DockerEventSchema),
  complete: z.boolean(),
  dropped_frames: z.number(),
  dropped_events: z.number(),
  reason: z
    .enum([
      'complete',
      'limit',
      'timeout',
      'interrupted',
      'malformed',
      'close',
      'reconnect_exhausted',
    ])
    .optional(),
  max_events: z.number(),
  accumulated_bytes: z.number(),
  reconnect_attempts: z.number().optional(),
});
export type DockerEventCollection = z.infer<typeof DockerEventCollectionSchema>;

// ---------------------------------------------------------------------------
// Resource sample
// ---------------------------------------------------------------------------

export const ResourceSampleSchema = z.object({
  container_id: z.string(),
  timestamp: z.string().datetime({ offset: true }),
  cpu_percent: z.number().optional(),
  memory_usage: z.number().optional(), // bytes
  memory_limit: z.number().optional(), // bytes
  memory_percent: z.number().optional(),
  network_rx: z.number().optional(),
  network_tx: z.number().optional(),
  pids: z.number().optional(),
  block_read: z.number().optional(),
  block_write: z.number().optional(),
});
export type ResourceSample = z.infer<typeof ResourceSampleSchema>;

// ---------------------------------------------------------------------------
// Log output
// ---------------------------------------------------------------------------

export const LogOutputSchema = z.object({
  container_id: z.string(),
  logs: z.string(),
  truncated: z.boolean(),
  complete: z.boolean().optional(),
  reason: z.enum(['complete', 'truncated', 'timeout', 'error', 'close']).optional(),
  lines: z.number(),
  bytes: z.number(),
  since: z.string().optional(),
  tail: z.number().optional(),
});
export type LogOutput = z.infer<typeof LogOutputSchema>;

export interface LogOptions {
  tail?: number;
  since?: string;
  maxLines?: number;
  maxBytes?: number;
  /** Idle/overall timeout for the log stream (default 5000). */
  timeoutMs?: number;
}

export interface RecentEventsOptions {
  since?: string;
  until?: string;
  limit?: number;
  /** Idle timeout for the event stream (default 5000). */
  timeoutMs?: number;
  /** Reconnect after an unexpected stream close/error (default true). */
  reconnect?: boolean;
  /** Maximum reconnects after the initial connection (default 5). */
  maxReconnectAttempts?: number;
  /** Base backoff in milliseconds (default 250). */
  baseReconnectDelayMs?: number;
  /** Maximum backoff in milliseconds (default 5000). */
  maxReconnectDelayMs?: number;
}

// ---------------------------------------------------------------------------
// Topology graph
// ---------------------------------------------------------------------------

export const RuntimeNodeSchema = z.object({
  id: z.string(),
  type: EntityTypeSchema,
  label: z.string(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});
export type RuntimeNode = z.infer<typeof RuntimeNodeSchema>;

export const RuntimeEdgeSchema = z.object({
  source: z.string(),
  target: z.string(),
  relationship: z.string(), // exactly what was observed, no inferred dependency
  observed_via: z.string(),
});
export type RuntimeEdge = z.infer<typeof RuntimeEdgeSchema>;

export const RuntimeTopologySchema = z.object({
  nodes: z.array(RuntimeNodeSchema),
  edges: z.array(RuntimeEdgeSchema),
  coverage: z.enum(['complete', 'partial', 'unavailable']).optional(),
  containers_scanned: z.number().optional(),
  containers_skipped: z
    .array(
      z.object({
        container_id: z.string(),
        reason: z.string(),
      })
    )
    .optional(),
});
export type RuntimeTopology = z.infer<typeof RuntimeTopologySchema>;

// ---------------------------------------------------------------------------
// Diagnostic finding (evidence-backed, deterministic)
// ---------------------------------------------------------------------------

export const AffectedEntitySchema = z.object({
  type: EntityTypeSchema,
  id: z.string(),
  name: z.string().optional(),
});

export const DiagnosticFindingSchema = z.object({
  finding_id: z.string().uuid(),
  rule_id: z.string(),
  title: z.string(),
  severity: SeveritySchema,
  confidence: ConfidenceSchema,
  explanation: z.string(),
  observed_facts: z.array(z.string()),
  evidence_ids: z.array(z.string()),
  timestamps: z.object({
    observed_at: z.string().datetime({ offset: true }),
    first_seen: z.string().datetime({ offset: true }).optional(),
    last_seen: z.string().datetime({ offset: true }).optional(),
  }),
  affected_entities: z.array(AffectedEntitySchema),
  alternative_possibilities: z.array(z.string()).default([]),
  recommended_next_steps: z.array(z.string()),
});
export type DiagnosticFinding = z.infer<typeof DiagnosticFindingSchema>;

export const IncidentReportSchema = z.object({
  container_id: z.string(),
  container_name: z.string().optional(),
  title: z.string(),
  summary: z.string(),
  generated_at: z.string().datetime({ offset: true }),
  findings: z.array(DiagnosticFindingSchema),
  evidence: z.array(EvidenceRecordSchema),
  event_collection: DockerEventCollectionSchema.optional(),
});
export type IncidentReport = z.infer<typeof IncidentReportSchema>;

// ---------------------------------------------------------------------------
// Security finding (runtime configuration review, phase 3)
// ---------------------------------------------------------------------------

export const SecurityFindingSchema = z.object({
  rule: z.string(),
  severity: SeveritySchema,
  evidence: z.string(),
  explanation: z.string(),
  remediation: z.string().optional(),
});
export type SecurityFinding = z.infer<typeof SecurityFindingSchema>;

export const EnvironmentSnapshotSchema = z.object({
  snapshot_id: z.string().uuid(),
  captured_at: z.string().datetime({ offset: true }),
  payload: z.unknown(),
});
export type EnvironmentSnapshot = z.infer<typeof EnvironmentSnapshotSchema>;

export const SnapshotChangeSchema = z.object({
  path: z.string(),
  base: z.unknown().optional(),
  comparison: z.unknown().optional(),
});
export type SnapshotChange = z.infer<typeof SnapshotChangeSchema>;

export const SnapshotDiffSchema = z.object({
  base_snapshot_id: z.string().uuid(),
  comparison_snapshot_id: z.string().uuid(),
  changes: z.array(SnapshotChangeSchema),
});
export type SnapshotDiff = z.infer<typeof SnapshotDiffSchema>;

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

export function validateEnvironment(value: unknown): DockerEnvironment {
  return DockerEnvironmentSchema.parse(value);
}
export function validateContainerSummary(value: unknown): ContainerSummary {
  return ContainerSummarySchema.parse(value);
}
export function validateContainerInspection(value: unknown): ContainerInspection {
  return ContainerInspectionSchema.parse(value);
}
export function validateDockerEvent(value: unknown): DockerEvent {
  return DockerEventSchema.parse(value);
}
export function validateDockerEventCollection(value: unknown): DockerEventCollection {
  return DockerEventCollectionSchema.parse(value);
}
export function validateResourceSample(value: unknown): ResourceSample {
  return ResourceSampleSchema.parse(value);
}
export function validateLogOutput(value: unknown): LogOutput {
  return LogOutputSchema.parse(value);
}
export function validateRuntimeTopology(value: unknown): RuntimeTopology {
  return RuntimeTopologySchema.parse(value);
}
export function validateSecurityFinding(value: unknown): SecurityFinding {
  return SecurityFindingSchema.parse(value);
}
export function validateDiagnosticFinding(value: unknown): DiagnosticFinding {
  return DiagnosticFindingSchema.parse(value);
}
export function validateIncidentReport(value: unknown): IncidentReport {
  return IncidentReportSchema.parse(value);
}
