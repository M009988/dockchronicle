/**
 * FakeDockerEngine — deterministic test double for DockerEngine.
 *
 * Used by unit and contract tests so the full suite runs CI-side without a
 * Docker daemon. Pre-loaded with configurable fixtures; every method returns
 * normalized domain models (never raw dockerode shapes).
 */

import type {
  ContainerSummary,
  ContainerInspection,
  DockerEnvironment,
  DockerEvent,
  DockerEventCollection,
  ResourceSample,
  LogOptions,
  LogOutput,
} from '../models/index.js';
import { DockerEngineError, type DockerEngine, type DockerApiNegotiation } from './engine.js';
import { boundWithNotice, redactLogLine } from '../util/redaction.js';

export interface FakeDockerEngineOptions {
  environment?: Partial<DockerEnvironment>;
  containers?: ContainerSummary[];
  inspections?: Record<string, ContainerInspection>;
  events?: DockerEvent[];
  logs?: Record<string, string>;
  samples?: Record<string, ResourceSample>;
  failOn?: string[];
}

export class FakeDockerEngine implements DockerEngine {
  private environment: DockerEnvironment;
  private containers: ContainerSummary[];
  private inspections: Record<string, ContainerInspection>;
  private events: DockerEvent[];
  private logs: Record<string, string>;
  private samples: Record<string, ResourceSample>;
  private failOn: Set<string>;
  private closed = false;

  constructor(opts: FakeDockerEngineOptions = {}) {
    this.environment = {
      server_version: opts.environment?.server_version ?? '29.0.0',
      api_version: opts.environment?.api_version ?? '1.45',
      os: opts.environment?.os ?? 'linux',
      arch: opts.environment?.arch ?? 'amd64',
      storage_driver: opts.environment?.storage_driver ?? 'overlay2',
      logging_driver: opts.environment?.logging_driver ?? 'json-file',
      security_options: opts.environment?.security_options ?? ['seccomp=default'],
      docker_root_dir: opts.environment?.docker_root_dir ?? '/var/lib/docker',
      kernel_version: opts.environment?.kernel_version,
    };
    this.containers = opts.containers ?? [];
    this.inspections = opts.inspections ?? {};
    this.events = opts.events ?? [];
    this.logs = opts.logs ?? {};
    this.samples = opts.samples ?? {};
    this.failOn = new Set(opts.failOn ?? []);
  }

  private fail(method: string): void {
    if (this.failOn.has(method)) {
      throw new DockerEngineError(`Injected failure: ${method}`, 'INJECTED_FAILURE');
    }
  }

  async ping(): Promise<DockerApiNegotiation> {
    this.fail('ping');
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    return {
      server_version: this.environment.server_version,
      api_version: this.environment.api_version,
      negotiated_api_version: this.environment.api_version,
    };
  }

  async info(): Promise<DockerEnvironment> {
    this.fail('info');
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    return { ...this.environment };
  }

  async listContainers(): Promise<ContainerSummary[]> {
    this.fail('listContainers');
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    return this.containers;
  }

  async inspectContainer(id: string): Promise<ContainerInspection> {
    this.fail('inspectContainer');
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    const insp = this.inspections[id];
    if (!insp) {
      throw Object.assign(
        new DockerEngineError(`No such container: ${id}`, 'CONTAINER_NOT_FOUND'),
        { statusCode: 404 }
      );
    }
    return { ...insp };
  }

  async containerLogs(id: string, opts?: LogOptions): Promise<LogOutput> {
    this.fail('containerLogs');
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    const text = this.logs[id] ?? '';
    const maxLines = opts?.maxLines ?? 200;
    const maxBytes = opts?.maxBytes ?? 64 * 1024;
    const redacted = text.split('\n').map(redactLogLine).join('\n');
    const bounded = boundWithNotice(redacted, maxLines, maxBytes);
    return {
      container_id: id,
      logs: bounded.output,
      truncated: bounded.truncated,
      complete: !bounded.truncated,
      reason: bounded.truncated ? 'truncated' : 'complete',
      lines: bounded.output === '' ? 0 : bounded.output.split('\n').length,
      bytes: new TextEncoder().encode(bounded.output).length,
      since: opts?.since,
      tail: opts?.tail,
    };
  }

  async recentEvents(opts?: {
    since?: string;
    until?: string;
    limit?: number;
  }): Promise<DockerEventCollection> {
    this.fail('recentEvents');
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    let result = [...this.events];
    if (opts?.limit) result = result.slice(0, opts.limit);
    const limit = opts?.limit ?? 200;
    return {
      events: result,
      complete: result.length <= limit,
      dropped_frames: 0,
      dropped_events: Math.max(0, this.events.length - result.length),
      reason: this.events.length > result.length ? 'limit' : 'complete',
      max_events: limit,
      accumulated_bytes: JSON.stringify(result).length,
    };
  }

  async sampleResources(id: string): Promise<ResourceSample> {
    this.fail('sampleResources');
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    const sample = this.samples[id];
    if (!sample) {
      throw Object.assign(
        new DockerEngineError(`No such container: ${id}`, 'CONTAINER_NOT_FOUND'),
        { statusCode: 404 }
      );
    }
    return { ...sample };
  }

  async close(): Promise<void> {
    this.closed = true;
  }

  /** Test-only helpers. */

  setEnvironment(env: Partial<DockerEnvironment>): void {
    this.environment = { ...this.environment, ...env };
  }

  setContainers(containers: ContainerSummary[]): void {
    this.containers = containers;
  }

  setInspections(inspections: Record<string, ContainerInspection>): void {
    this.inspections = inspections;
  }

  setEvents(events: DockerEvent[]): void {
    this.events = events;
  }

  setLogs(id: string, logs: string): void {
    this.logs[id] = logs;
  }

  setSamples(samples: Record<string, ResourceSample>): void {
    this.samples = samples;
  }

  injectFailure(method: string): void {
    this.failOn.add(method);
  }

  clearFailures(): void {
    this.failOn.clear();
  }
}

export function createFakeDockerEngine(opts: FakeDockerEngineOptions = {}): DockerEngine {
  return new FakeDockerEngine(opts);
}
