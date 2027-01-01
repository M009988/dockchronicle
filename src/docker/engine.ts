/**
 * Docker Engine port interface.
 *
 * DockChronicle depends on this interface, never on dockerode directly. This
 * keeps the core testable with FakeDockerEngine and read-oriented by design.
 *
 * No mutating operations (create, start, stop, restart, exec, pull, push,
 * prune, build) are present. No child_process / Docker CLI shelling out.
 */

import type {
  ContainerSummary,
  ContainerInspection,
  DockerEnvironment,
  DockerEventCollection,
  ResourceSample,
  LogOptions,
  LogOutput,
} from '../models/index.js';

/** Error raised when Docker is unreachable or misconfigured. */
export class DockerEngineError extends Error {
  constructor(
    message: string,
    public readonly code?: string
  ) {
    super(message);
    this.name = 'DockerEngineError';
  }
}

/** Error raised when the Docker API version cannot be negotiated. */
export class DockerVersionNegotiationError extends DockerEngineError {
  constructor(message: string) {
    super(message, 'VERSION_NEGOTIATION_FAILED');
    this.name = 'DockerVersionNegotiationError';
  }
}

/** Capabilities discovered by negotiating with the Docker daemon. */
export interface DockerApiNegotiation {
  server_version: string;
  api_version: string;
  negotiated_api_version: string;
}

/** Read-oriented Docker Engine surface. */
export interface DockerEngine {
  /** Ping the daemon and negotiate API compatibility. */
  ping(): Promise<DockerApiNegotiation>;

  /** Return daemon/environment information. */
  info(): Promise<DockerEnvironment>;

  /** List containers (optionally all, including stopped). */
  listContainers(opts?: { all?: boolean }): Promise<ContainerSummary[]>;

  /** Inspect a single container by id. */
  inspectContainer(id: string): Promise<ContainerInspection>;

  /** Get bounded container logs. */
  containerLogs(id: string, opts?: LogOptions): Promise<LogOutput>;

  /** Get recent Docker events (bounded, from the live stream or history). */
  recentEvents(opts?: {
    since?: string;
    until?: string;
    limit?: number;
  }): Promise<DockerEventCollection>;

  /** Sample container CPU/memory resources (one-shot /stats read). */
  sampleResources(id: string): Promise<ResourceSample>;

  /** Close any open streams / connections. */
  close(): Promise<void>;
}
