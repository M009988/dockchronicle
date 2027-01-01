/**
 * Dockerode-backed DockerEngine implementation.
 *
 * Connects to a local Docker endpoint (Unix socket or Windows named pipe),
 * negotiates API compatibility, and exposes the read-oriented DockerEngine
 * interface. Never shells out to the Docker CLI.
 */

import Docker from 'dockerode';
import type {
  ContainerSummary,
  ContainerInspection,
  DockerEnvironment,
  DockerEvent,
  ResourceSample,
  LogOptions,
  LogOutput,
} from '../models/index.js';
import { DockerEngineError, type DockerEngine, type DockerApiNegotiation } from './engine.js';
import { boundWithNotice, redactLogLine } from '../util/redaction.js';
import type { ResolvedDockerOptions } from '../config.js';

/** dockerode's `events()` is real at runtime but not typed in these definitions. */
interface DockerWithEvents extends Docker {
  events?: (opts?: { since?: string; until?: string }) => NodeJS.ReadableStream;
}

function toShortId(id: string): string {
  return id.substring(0, 12);
}

function mapPorts(rawPorts: unknown[] = []): Array<{ private_port: number; public_port?: number; type: 'tcp' | 'udp'; ip?: string }> {
  return rawPorts.map((p) => {
    const rp = (p as { PrivatePort?: number; PublicPort?: number; Type?: string; IP?: string });
    const type = (rp.Type ?? 'tcp') === 'udp' ? 'udp' : 'tcp';
    return {
      private_port: rp.PrivatePort ?? 0,
      public_port: rp.PublicPort,
      type,
      ip: rp.IP,
    };
  });
}

function mapMounts(rawMounts: unknown[] = []): Array<{ source: string; destination: string; mode: string; rw: boolean }> {
  return rawMounts.map((m) => {
    const rm = (m as { Source?: string; Destination?: string; Mode?: string; RW?: boolean });
    return {
      source: rm.Source ?? '',
      destination: rm.Destination ?? '',
      mode: rm.Mode ?? '',
      rw: !!rm.RW,
    };
  });
}

export function normalizeContainerInfo(raw: any): ContainerSummary {
  return {
    id: raw.Id,
    short_id: toShortId(raw.Id),
    names: Array.isArray(raw.Names) ? raw.Names : [],
    image: raw.Image,
    image_id: raw.ImageID,
    state: raw.State,
    status: raw.Status,
    created: raw.Created ? new Date(raw.Created * 1000).toISOString() : undefined,
    ports: mapPorts(raw.Ports),
    mounts: mapMounts(raw.Mounts),
  };
}

export function normalizeContainerInspect(raw: any): ContainerInspection {
  const state = raw.State ?? {};
  const hostConfig = raw.HostConfig ?? {};
  const config = raw.Config ?? {};
  const networkSettings = raw.NetworkSettings ?? {};

  return {
    id: raw.Id,
    name: (raw.Name ?? '').replace(/^\//, ''),
    image: raw.Image,
    image_id: raw.ImageID,
    state: {
      status: state.Status,
      running: !!state.Running,
      paused: !!state.Paused,
      restarting: !!state.Restarting,
      oom_killed: state.OOMKilled,
      dead: state.Dead,
      exit_code: state.ExitCode,
      finished_at: state.FinishedAt || undefined,
      started_at: state.StartedAt || undefined,
    },
    restart_count: raw.RestartCount,
    host_config: {
      restart_policy: hostConfig.RestartPolicy
        ? { name: hostConfig.RestartPolicy.Name, maximum_retry_count: hostConfig.RestartPolicy.MaximumRetryCount }
        : undefined,
      network_mode: hostConfig.NetworkMode,
      pid_mode: hostConfig.PidMode,
      ipc_mode: hostConfig.IpcMode,
      privileged: hostConfig.Privileged,
      readonly_rootfs: hostConfig.ReadonlyRootfs,
      cpu_period: hostConfig.CpuPeriod,
      cpu_quota: hostConfig.CpuQuota,
      memory: hostConfig.Memory,
      memory_swap: hostConfig.MemorySwap,
      cap_add: Array.isArray(hostConfig.CapAdd) ? hostConfig.CapAdd : undefined,
      devices: hostConfig.Devices,
      binds: hostConfig.Binds,
    },
    config: {
      hostname: config.Hostname,
      env: Array.isArray(config.Env) ? config.Env.map((e: string) => e.split('=')[0] + '=[REDACTED]') : undefined,
      labels: config.Labels,
      healthcheck: config.Healthcheck,
    },
    network_settings: {
      networks: networkSettings.Networks,
      ports: networkSettings.Ports,
    },
  };
}

function computeCpuPercent(stats: any): number | undefined {
  const cpu = stats.cpu_stats;
  const pre = stats.precpu_stats;
  if (!cpu || !pre || !cpu.cpu_usage) return undefined;
  const cpuDelta = cpu.cpu_usage.total_usage - pre.cpu_usage.total_usage;
  const systemDelta = cpu.system_cpu_usage - pre.system_cpu_usage;
  if (systemDelta > 0 && cpuDelta > 0) {
    const online = cpu.online_cpus || cpu.cpu_usage.percpu_usage?.length || 1;
    return (cpuDelta / systemDelta) * online * 100;
  }
  return undefined;
}

export function normalizeResourceSample(containerId: string, stats: any): ResourceSample {
  const mem = stats.memory_stats ?? {};
  const usage = mem.usage;
  const limit = mem.limit;
  return {
    container_id: containerId,
    timestamp: stats.read ? new Date(stats.read).toISOString() : new Date().toISOString(),
    cpu_percent: computeCpuPercent(stats),
    memory_usage: usage,
    memory_limit: limit,
    memory_percent: usage != null && limit ? (usage / limit) * 100 : undefined,
    network_rx: undefined,
    network_tx: undefined,
  };
}

export class DockerodeEngine implements DockerEngine {
  private docker: Docker;
  private closed = false;

  constructor(opts: ResolvedDockerOptions) {
    this.docker = new Docker(opts as Docker.DockerOptions);
  }

  async ping(): Promise<DockerApiNegotiation> {
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    const [version] = await Promise.all([this.docker.version(), this.docker.info()]);
    const serverVersion = version.Version || version.ApiVersion || 'unknown';
    const apiVersion = version.ApiVersion || 'unknown';
    return {
      server_version: serverVersion,
      api_version: apiVersion,
      negotiated_api_version: apiVersion,
    };
  }

  async info(): Promise<DockerEnvironment> {
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    const raw = await this.docker.info();
    return {
      server_version: raw.ServerVersion ?? raw.Version ?? 'unknown',
      api_version: raw.APIVersion ?? 'unknown',
      os: raw.OSType ?? 'unknown',
      arch: raw.Architecture ?? 'unknown',
      storage_driver: raw.Driver ?? 'unknown',
      logging_driver: raw.LoggingDriver ?? 'unknown',
      security_options: Array.isArray(raw.SecurityOptions) ? raw.SecurityOptions : [],
      docker_root_dir: raw.DockerRootDir ?? '/var/lib/docker',
      kernel_version: raw.KernelVersion,
    };
  }

  async listContainers(opts?: { all?: boolean }): Promise<ContainerSummary[]> {
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    const raw = await this.docker.listContainers({ all: opts?.all });
    return raw.map(normalizeContainerInfo);
  }

  async inspectContainer(id: string): Promise<ContainerInspection> {
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    const container = this.docker.getContainer(id);
    const raw = await container.inspect();
    return normalizeContainerInspect(raw);
  }

  async containerLogs(id: string, opts?: LogOptions): Promise<LogOutput> {
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    const container = this.docker.getContainer(id);
    const maxLines = opts?.maxLines ?? 200;
    const maxBytes = opts?.maxBytes ?? 64 * 1024;
    const tail = opts?.tail ?? 100;
    const since = opts?.since;

    const raw: Buffer = await container.logs({
      stdout: true,
      stderr: true,
      tail,
      since,
      follow: false,
      timestamps: true,
    });

    let text = raw.toString('utf-8');
    text = text.split('\n').map(redactLogLine).join('\n');
    const bounded = boundWithNotice(text, maxLines, maxBytes);
    return {
      container_id: id,
      logs: bounded.output,
      truncated: bounded.truncated,
      lines: text.split('\n').length,
      bytes: new TextEncoder().encode(text).length,
      since,
      tail,
    };
  }

  async recentEvents(opts?: { since?: string; until?: string; limit?: number }): Promise<DockerEvent[]> {
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    const dw = this.docker as DockerWithEvents;
    const eventsFn = dw.events;
    if (!eventsFn) {
      return [];
    }

    return new Promise((resolve, reject) => {
      const collected: DockerEvent[] = [];
      const limit = opts?.limit ?? 200;
      let stream: NodeJS.ReadableStream;

      try {
        stream = eventsFn.call(dw, { since: opts?.since, until: opts?.until });
      } catch (err) {
        reject(err instanceof Error ? err : new DockerEngineError('Failed to open event stream', 'STREAM_OPEN_FAILED'));
        return;
      }

      stream.on('data', (chunk: Buffer | string) => {
        const text = chunk.toString('utf-8').trim();
        if (!text) return;
        try {
          const parsed = JSON.parse(text);
          const rawActor = parsed.Actor as { ID?: string; Attributes?: Record<string, string> } | undefined;
          const event: DockerEvent = {
            id: crypto.randomUUID(),
            type: parsed.Type,
            action: parsed.Action,
            actor: rawActor?.ID
              ? { id: rawActor.ID, attributes: rawActor.Attributes }
              : undefined,
            time: parsed.time ? new Date(parsed.time * 1000).toISOString() : undefined,
            time_nano: parsed.timeNano,
            attributes: parsed.Attributes ?? {},
          };
          collected.push(event);
        } catch {
          // Ignore unparseable event frames.
        }
        if (collected.length >= limit) {
          (stream as unknown as { destroy(): void }).destroy();
        }
      });

      stream.on('end', () => resolve(collected.slice(0, limit)));
      stream.on('error', (err) => reject(err));
      setTimeout(() => {
        try { (stream as unknown as { destroy(): void }).destroy(); } catch {}
        resolve(collected.slice(0, limit));
      }, 5000).unref?.();
    });
  }

  async sampleResources(id: string): Promise<ResourceSample> {
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    const container = this.docker.getContainer(id);
    const stats = await container.stats({ stream: false, 'one-shot': true });
    return normalizeResourceSample(id, stats);
  }

  async close(): Promise<void> {
    this.closed = true;
  }
}

export function createDockerodeEngine(opts: ResolvedDockerOptions): DockerEngine {
  return new DockerodeEngine(opts);
}