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
  DockerEventCollection,
  ResourceSample,
  LogOptions,
  LogOutput,
  DockerMount,
} from '../models/index.js';
import { DockerEngineError, type DockerEngine, type DockerApiNegotiation } from './engine.js';
import {
  boundWithNotice,
  isSecretEnvName,
  redactCredentials,
  redactLogLine,
  stripAnsi,
} from '../util/redaction.js';
import type { ResolvedDockerOptions } from '../config.js';

function toShortId(id: string): string {
  return id.substring(0, 12);
}

function mapPorts(
  rawPorts: unknown[] = []
): Array<{ private_port: number; public_port?: number; type: 'tcp' | 'udp'; ip?: string }> {
  return rawPorts.map((p) => {
    const rp = p as { PrivatePort?: number; PublicPort?: number; Type?: string; IP?: string };
    const type = (rp.Type ?? 'tcp') === 'udp' ? 'udp' : 'tcp';
    return {
      private_port: rp.PrivatePort ?? 0,
      public_port: rp.PublicPort,
      type,
      ip: rp.IP,
    };
  });
}

function mapMounts(
  rawMounts: unknown[] = []
): Array<{ source: string; destination: string; mode: string; rw: boolean }> {
  return rawMounts.map((m) => {
    const rm = m as { Source?: string; Destination?: string; Mode?: string; RW?: boolean };
    return {
      source: rm.Source ?? '',
      destination: rm.Destination ?? '',
      mode: rm.Mode ?? '',
      rw: !!rm.RW,
    };
  });
}

export function normalizeContainerInfo(raw: unknown): ContainerSummary {
  const rr = raw as Record<string, unknown>;
  return {
    id: String(rr.Id ?? ''),
    short_id: toShortId(String(rr.Id ?? '')),
    names: Array.isArray(rr.Names) ? rr.Names.map(String) : [],
    image: String(rr.Image ?? ''),
    image_id: typeof rr.ImageID === 'string' ? rr.ImageID : undefined,
    state: String(rr.State ?? ''),
    status: String(rr.Status ?? ''),
    created: typeof rr.Created === 'number' ? new Date(rr.Created * 1000).toISOString() : undefined,
    ports: mapPorts(Array.isArray(rr.Ports) ? rr.Ports : []),
    mounts: mapMounts(Array.isArray(rr.Mounts) ? rr.Mounts : []),
  };
}

function normalizeMountType(value: unknown): DockerMount['type'] {
  if (
    value === 'volume' ||
    value === 'tmpfs' ||
    value === 'npipe' ||
    value === 'cluster' ||
    value === 'image'
  ) {
    return value;
  }
  return 'bind';
}

function parseBindSpec(spec: string): { source: string; destination: string; mode?: string } {
  const windows = /^([A-Za-z]:[\\/].*?):((?:[A-Za-z]:[\\/]|\/|\\\\).*?)(?::([^:]+))?$/.exec(spec);
  if (windows) {
    return {
      source: windows[1],
      destination: windows[2],
      mode: windows[3],
    };
  }

  const parts = spec.split(':');
  if (parts.length < 2) {
    return { source: spec, destination: spec };
  }
  return {
    source: parts[0],
    destination: parts[1],
    mode: parts.length > 2 ? parts.slice(2).join(',') : undefined,
  };
}

function normalizeInspectionMounts(rawMounts: unknown, bindSpecs: unknown): DockerMount[] {
  const mounts: DockerMount[] = [];
  if (Array.isArray(rawMounts)) {
    for (const raw of rawMounts) {
      if (typeof raw !== 'object' || raw === null) continue;
      const mount = raw as Record<string, unknown>;
      const type = normalizeMountType(mount.Type);
      const source =
        typeof mount.Source === 'string'
          ? mount.Source
          : typeof mount.Name === 'string'
            ? mount.Name
            : '';
      const destination = typeof mount.Destination === 'string' ? mount.Destination : '';
      if (!destination) continue;
      const readOnly =
        typeof mount.RW === 'boolean'
          ? !mount.RW
          : typeof mount.ReadOnly === 'boolean'
            ? mount.ReadOnly
            : false;
      const mode = typeof mount.Mode === 'string' ? mount.Mode : undefined;
      const propagation = typeof mount.Propagation === 'string' ? mount.Propagation : undefined;
      mounts.push({
        type,
        source,
        destination,
        read_write: !readOnly,
        read_only: readOnly,
        mode,
        propagation,
        name: typeof mount.Name === 'string' ? mount.Name : undefined,
        driver: typeof mount.Driver === 'string' ? mount.Driver : undefined,
        consistency: typeof mount.Consistency === 'string' ? mount.Consistency : undefined,
      });
    }
  }

  if (mounts.length === 0 && Array.isArray(bindSpecs)) {
    for (const spec of bindSpecs) {
      if (typeof spec !== 'string') continue;
      const parsed = parseBindSpec(spec);
      const modeParts = parsed.mode?.split(',') ?? [];
      const readOnly = modeParts.includes('ro');
      const propagation = modeParts.find((mode) =>
        ['private', 'rprivate', 'shared', 'rshared', 'slave', 'rslave'].includes(mode)
      );
      mounts.push({
        type: 'bind',
        source: parsed.source,
        destination: parsed.destination,
        read_write: !readOnly,
        read_only: readOnly,
        mode: parsed.mode,
        propagation,
      });
    }
  }

  return mounts;
}

export function normalizeContainerInspect(raw: unknown): ContainerInspection {
  const rr = raw as Record<string, unknown>;
  const state = (rr.State as Record<string, unknown> | undefined) ?? {};
  const hostConfig = (rr.HostConfig as Record<string, unknown> | undefined) ?? {};
  const config = (rr.Config as Record<string, unknown> | undefined) ?? {};
  const networkSettings = (rr.NetworkSettings as Record<string, unknown> | undefined) ?? {};
  const restartPolicy = hostConfig.RestartPolicy as Record<string, unknown> | undefined;

  return {
    id: String(rr.Id ?? ''),
    name: String(rr.Name ?? '').replace(/^\//, ''),
    image: String(rr.Image ?? ''),
    image_id: typeof rr.ImageID === 'string' ? rr.ImageID : undefined,
    state: {
      status: String(state.Status ?? ''),
      running: !!state.Running,
      paused: !!state.Paused,
      restarting: !!state.Restarting,
      oom_killed: typeof state.OOMKilled === 'boolean' ? state.OOMKilled : undefined,
      dead: typeof state.Dead === 'boolean' ? state.Dead : undefined,
      exit_code: typeof state.ExitCode === 'number' ? state.ExitCode : undefined,
      finished_at: typeof state.FinishedAt === 'string' ? state.FinishedAt : undefined,
      started_at: typeof state.StartedAt === 'string' ? state.StartedAt : undefined,
    },
    restart_count: typeof rr.RestartCount === 'number' ? rr.RestartCount : undefined,
    mounts: normalizeInspectionMounts(rr.Mounts, hostConfig.Binds),
    host_config: {
      restart_policy: restartPolicy
        ? {
            name: String(restartPolicy.Name ?? ''),
            maximum_retry_count:
              typeof restartPolicy.MaximumRetryCount === 'number'
                ? restartPolicy.MaximumRetryCount
                : undefined,
          }
        : undefined,
      network_mode: typeof hostConfig.NetworkMode === 'string' ? hostConfig.NetworkMode : undefined,
      pid_mode: typeof hostConfig.PidMode === 'string' ? hostConfig.PidMode : undefined,
      ipc_mode: typeof hostConfig.IpcMode === 'string' ? hostConfig.IpcMode : undefined,
      privileged: typeof hostConfig.Privileged === 'boolean' ? hostConfig.Privileged : undefined,
      readonly_rootfs:
        typeof hostConfig.ReadonlyRootfs === 'boolean' ? hostConfig.ReadonlyRootfs : undefined,
      cpu_period: typeof hostConfig.CpuPeriod === 'number' ? hostConfig.CpuPeriod : undefined,
      cpu_quota: typeof hostConfig.CpuQuota === 'number' ? hostConfig.CpuQuota : undefined,
      memory: typeof hostConfig.Memory === 'number' ? hostConfig.Memory : undefined,
      memory_swap: typeof hostConfig.MemorySwap === 'number' ? hostConfig.MemorySwap : undefined,
      cap_add: Array.isArray(hostConfig.CapAdd) ? hostConfig.CapAdd : undefined,
      cap_drop: Array.isArray(hostConfig.CapDrop)
        ? hostConfig.CapDrop.filter((v): v is string => typeof v === 'string')
        : undefined,
      devices: Array.isArray(hostConfig.Devices) ? hostConfig.Devices : undefined,
      binds: Array.isArray(hostConfig.Binds) ? hostConfig.Binds.map(String) : undefined,
      security_opt: Array.isArray(hostConfig.SecurityOpt)
        ? hostConfig.SecurityOpt.filter((v): v is string => typeof v === 'string')
        : undefined,
      pids_limit: typeof hostConfig.PidsLimit === 'number' ? hostConfig.PidsLimit : undefined,
      uts_mode: typeof hostConfig.UtsMode === 'string' ? hostConfig.UtsMode : undefined,
      cgroupns_mode:
        typeof hostConfig.CgroupnsMode === 'string' ? hostConfig.CgroupnsMode : undefined,
      userns_mode: typeof hostConfig.UsernsMode === 'string' ? hostConfig.UsernsMode : undefined,
      nano_cpus: typeof hostConfig.NanoCpus === 'number' ? hostConfig.NanoCpus : undefined,
    },
    config: {
      hostname: typeof config.Hostname === 'string' ? config.Hostname : undefined,
      user: typeof config.User === 'string' ? config.User : undefined,
      env: Array.isArray(config.Env)
        ? config.Env.filter((e): e is string => typeof e === 'string').map(
            (e) => e.split('=')[0] + '=[REDACTED]'
          )
        : undefined,
      labels:
        typeof config.Labels === 'object' && config.Labels !== null
          ? Object.fromEntries(
              Object.entries(config.Labels)
                .filter((entry): entry is [string, string] => typeof entry[1] === 'string')
                .map(([key, value]) => [
                  key,
                  isSecretEnvName(key) ? '[REDACTED]' : redactCredentials(value),
                ])
            )
          : undefined,
      healthcheck:
        typeof config.Healthcheck === 'object' && config.Healthcheck !== null
          ? (() => {
              const health = config.Healthcheck as Record<string, unknown>;
              return {
                test: Array.isArray(health.Test)
                  ? health.Test.filter((v): v is string => typeof v === 'string').map(redactLogLine)
                  : undefined,
                interval: typeof health.Interval === 'number' ? health.Interval : undefined,
                timeout: typeof health.Timeout === 'number' ? health.Timeout : undefined,
                retries: typeof health.Retries === 'number' ? health.Retries : undefined,
                start_period:
                  typeof health.StartPeriod === 'number' ? health.StartPeriod : undefined,
              };
            })()
          : undefined,
    },
    network_settings: {
      networks:
        typeof networkSettings.Networks === 'object' && networkSettings.Networks !== null
          ? (networkSettings.Networks as Record<string, unknown>)
          : undefined,
      ports:
        typeof networkSettings.Ports === 'object' && networkSettings.Ports !== null
          ? (networkSettings.Ports as Record<string, unknown>)
          : undefined,
    },
  };
}

function computeCpuPercent(stats: Record<string, unknown>): number | undefined {
  const cpu = stats.cpu_stats as Record<string, unknown> | undefined;
  const pre = stats.precpu_stats as Record<string, unknown> | undefined;
  if (!cpu || !pre || !cpu.cpu_usage) return undefined;
  const cpuUsage = cpu.cpu_usage as Record<string, unknown>;
  const preCpuUsage = pre.cpu_usage as Record<string, unknown>;
  const totalUsage = typeof cpuUsage.total_usage === 'number' ? cpuUsage.total_usage : 0;
  const preTotalUsage = typeof preCpuUsage.total_usage === 'number' ? preCpuUsage.total_usage : 0;
  const systemUsage = typeof cpu.system_cpu_usage === 'number' ? cpu.system_cpu_usage : 0;
  const preSystemUsage = typeof pre.system_cpu_usage === 'number' ? pre.system_cpu_usage : 0;
  const cpuDelta = totalUsage - preTotalUsage;
  const systemDelta = systemUsage - preSystemUsage;
  if (systemDelta > 0 && cpuDelta > 0) {
    const percpuUsage = Array.isArray(cpuUsage.percpu_usage) ? cpuUsage.percpu_usage.length : 0;
    const online = typeof cpu.online_cpus === 'number' ? cpu.online_cpus : percpuUsage || 1;
    return (cpuDelta / systemDelta) * online * 100;
  }
  return undefined;
}

export function demuxDockerLogBuffer(buffer: Buffer): string {
  if (buffer.length < 8) return buffer.toString('utf-8');

  const parts: string[] = [];
  let offset = 0;
  let looksMultiplexed = true;

  while (offset + 8 <= buffer.length) {
    const streamType = buffer[offset];
    const payloadLength = buffer.readUInt32BE(offset + 4);
    if (
      (streamType !== 0 && streamType !== 1 && streamType !== 2) ||
      payloadLength <= 0 ||
      offset + 8 + payloadLength > buffer.length
    ) {
      looksMultiplexed = false;
      break;
    }
    parts.push(buffer.subarray(offset + 8, offset + 8 + payloadLength).toString('utf-8'));
    offset += 8 + payloadLength;
  }

  if (!looksMultiplexed || offset !== buffer.length) return buffer.toString('utf-8');
  return parts.join('');
}

async function collectDockerLogStream(
  value: Buffer | NodeJS.ReadableStream,
  maxLines: number,
  maxBytes: number,
  timeoutMs = 5000
): Promise<{
  text: string;
  truncated: boolean;
  complete: boolean;
  reason: 'complete' | 'truncated' | 'timeout' | 'error' | 'close';
}> {
  if (Buffer.isBuffer(value)) {
    const text = demuxDockerLogBuffer(value);
    const bounded = boundWithNotice(text, maxLines, maxBytes);
    return {
      text: bounded.output,
      truncated: bounded.truncated,
      complete: !bounded.truncated,
      reason: bounded.truncated ? 'truncated' : 'complete',
    };
  }

  return new Promise((resolve) => {
    const decoder = new TextDecoder('utf-8', { fatal: false, ignoreBOM: false });
    const kept: string[] = [];
    let pending = '';
    let bytes = 0;
    let truncated = false;
    let settled = false;

    const finish = (
      reason: 'complete' | 'truncated' | 'timeout' | 'error' | 'close' = 'complete'
    ) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (pending) appendText(pending);
      const text = kept.join('\n');
      const bounded = truncated
        ? `${text}\n... [output bounded: ${kept.length} lines, ${bytes} bytes; truncated]`
        : text;
      resolve({
        text: bounded,
        truncated,
        complete: reason === 'complete',
        reason: truncated && reason === 'complete' ? 'truncated' : reason,
      });
    };

    const appendText = (text: string) => {
      if (truncated) return;
      const lineBytes = Buffer.byteLength(text, 'utf8');
      if (kept.length >= maxLines || bytes + lineBytes > maxBytes) {
        truncated = true;
        return;
      }
      kept.push(text);
      bytes += lineBytes;
      if (bytes >= maxBytes) truncated = true;
    };

    const consume = (chunk: Buffer | string) => {
      if (settled) return;
      const decoded = decoder.decode(typeof chunk === 'string' ? Buffer.from(chunk) : chunk, {
        stream: true,
      });
      pending += decoded;
      const parts = pending.split('\n');
      pending = parts.pop() ?? '';
      for (const part of parts) {
        appendText(redactLogLine(part));
        if (truncated) {
          try {
            (value as unknown as { destroy(): void }).destroy();
          } catch {}
          finish();
          return;
        }
      }
      if (Buffer.byteLength(pending, 'utf8') > maxBytes) {
        truncated = true;
        try {
          (value as unknown as { destroy(): void }).destroy();
        } catch {}
        finish();
      }
    };

    const timer: NodeJS.Timeout = setTimeout(() => {
      truncated = true;
      try {
        (value as unknown as { destroy(): void }).destroy();
      } catch {}
      finish('timeout');
    }, timeoutMs);
    timer.unref?.();

    value.on('data', consume);
    value.on('end', () => {
      const remaining = decoder.decode();
      if (remaining) pending += remaining;
      finish(truncated ? 'truncated' : 'complete');
    });
    value.on('close', () => finish(truncated ? 'truncated' : 'close'));
    value.on('error', () => {
      truncated = true;
      finish('error');
    });
  });
}

function toDockerEventTimestamp(value: string | undefined): number | undefined {
  if (!value) return undefined;
  if (/^\d+$/.test(value)) return Number(value);
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? Math.floor(parsed / 1000) : undefined;
}

function sanitizeAttributeMap(attributes: unknown): Record<string, string> {
  if (typeof attributes !== 'object' || attributes === null) return {};
  return Object.fromEntries(
    Object.entries(attributes)
      .filter((entry): entry is [string, string] => typeof entry[1] === 'string')
      .map(([key, value]) => [
        key,
        isSecretEnvName(key) ? '[REDACTED]' : redactCredentials(stripAnsi(value)),
      ])
  );
}

export function normalizeDockerEvent(parsed: Record<string, unknown>): DockerEvent {
  const rawActor = parsed.Actor as
    { ID?: string; Attributes?: Record<string, unknown> } | undefined;
  const rawAttributes = parsed.Attributes;
  const attributes = sanitizeAttributeMap(rawAttributes);
  return {
    id: crypto.randomUUID(),
    type: typeof parsed.Type === 'string' ? parsed.Type : 'unknown',
    action: typeof parsed.Action === 'string' ? parsed.Action : 'unknown',
    actor: rawActor?.ID
      ? {
          id: rawActor.ID,
          attributes: rawActor.Attributes ? sanitizeAttributeMap(rawActor.Attributes) : undefined,
        }
      : undefined,
    time: typeof parsed.time === 'number' ? new Date(parsed.time * 1000).toISOString() : undefined,
    time_nano: typeof parsed.timeNano === 'number' ? parsed.timeNano : undefined,
    attributes,
  };
}

export function normalizeResourceSample(containerId: string, stats: unknown): ResourceSample {
  const rr = stats as Record<string, unknown>;
  const mem = (rr.memory_stats as Record<string, unknown> | undefined) ?? {};
  const totalUsage = typeof mem.usage === 'number' ? mem.usage : undefined;
  const memStats =
    typeof mem.stats === 'object' && mem.stats !== null
      ? (mem.stats as Record<string, unknown>)
      : {};
  const inactiveFile =
    typeof memStats.inactive_file === 'number'
      ? memStats.inactive_file
      : typeof memStats.total_inactive_file === 'number'
        ? memStats.total_inactive_file
        : typeof memStats.cache === 'number'
          ? memStats.cache
          : 0;
  const usage = totalUsage !== undefined ? Math.max(0, totalUsage - inactiveFile) : undefined;
  const limit = typeof mem.limit === 'number' ? mem.limit : undefined;
  const networks = rr.networks;
  let networkRx: number | undefined;
  let networkTx: number | undefined;
  if (typeof networks === 'object' && networks !== null && Object.keys(networks).length > 0) {
    networkRx = 0;
    networkTx = 0;
    for (const network of Object.values(networks)) {
      if (typeof network !== 'object' || network === null) continue;
      const counters = network as Record<string, unknown>;
      if (typeof counters.rx_bytes === 'number') networkRx += counters.rx_bytes;
      if (typeof counters.tx_bytes === 'number') networkTx += counters.tx_bytes;
    }
  }
  const pids =
    typeof rr.pids_stats === 'object' && rr.pids_stats !== null
      ? (rr.pids_stats as Record<string, unknown>).current
      : undefined;
  let blockRead: number | undefined;
  let blockWrite: number | undefined;
  const ioStats =
    typeof rr.blkio_stats === 'object' && rr.blkio_stats !== null
      ? (rr.blkio_stats as Record<string, unknown>).io_service_bytes_recursive
      : undefined;
  if (Array.isArray(ioStats)) {
    blockRead = 0;
    blockWrite = 0;
    for (const entry of ioStats) {
      if (typeof entry !== 'object' || entry === null) continue;
      const io = entry as Record<string, unknown>;
      if (io.op === 'Read' && typeof io.value === 'number') blockRead += io.value;
      if (io.op === 'Write' && typeof io.value === 'number') blockWrite += io.value;
    }
  }
  let timestamp = new Date().toISOString();
  if (typeof rr.read === 'string') {
    const parsed = new Date(rr.read);
    if (Number.isFinite(parsed.getTime())) timestamp = parsed.toISOString();
  }
  return {
    container_id: containerId,
    timestamp,
    cpu_percent: computeCpuPercent(rr),
    memory_usage: usage,
    memory_limit: limit,
    memory_percent: usage != null && limit ? (usage / limit) * 100 : undefined,
    network_rx: networkRx,
    network_tx: networkTx,
    pids: typeof pids === 'number' ? pids : undefined,
    block_read: blockRead,
    block_write: blockWrite,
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
    const [raw, version] = await Promise.all([this.docker.info(), this.docker.version()]);
    return {
      server_version: raw.ServerVersion ?? raw.Version ?? 'unknown',
      api_version:
        (typeof raw.APIVersion === 'string' ? raw.APIVersion : undefined) ??
        (typeof (raw as unknown as Record<string, unknown>).ApiVersion === 'string'
          ? String((raw as unknown as Record<string, unknown>).ApiVersion)
          : typeof version.ApiVersion === 'string'
            ? version.ApiVersion
            : 'unknown'),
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

    const raw = (await container.logs({
      stdout: true,
      stderr: true,
      tail,
      since,
      follow: true,
      timestamps: true,
    })) as Buffer | NodeJS.ReadableStream;

    const collected = await collectDockerLogStream(raw, maxLines, maxBytes, 5000);
    const text = collected.text;
    return {
      container_id: id,
      logs: text,
      truncated: collected.truncated,
      complete: collected.complete,
      reason: collected.reason,
      lines: text === '' ? 0 : text.split('\n').length,
      bytes: new TextEncoder().encode(text).length,
      since,
      tail,
    };
  }

  async recentEvents(opts?: {
    since?: string;
    until?: string;
    limit?: number;
  }): Promise<DockerEventCollection> {
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');
    const stream = await this.docker.getEvents({
      since: toDockerEventTimestamp(opts?.since),
      until: toDockerEventTimestamp(opts?.until),
    });

    return new Promise((resolve, reject) => {
      const collected: DockerEvent[] = [];
      const limit = opts?.limit ?? 200;
      const maxFrameBytes = 64 * 1024;
      const maxAccumulatedBytes = 1024 * 1024;
      let accumulatedBytes = 0;
      let droppedFrames = 0;
      let droppedEvents = 0;
      let frameBuffer = '';
      let settled = false;
      let ended = false;
      const finish = (
        reason: DockerEventCollection['reason'] = 'complete',
        complete = reason === 'complete'
      ) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        resolve({
          events: collected.slice(0, limit),
          complete,
          dropped_frames: droppedFrames,
          dropped_events: droppedEvents,
          reason,
          max_events: limit,
          accumulated_bytes: accumulatedBytes,
        });
      };
      const timer = setTimeout(() => {
        try {
          (stream as unknown as { destroy(): void }).destroy();
        } catch {}
        finish('timeout', false);
      }, 5000);
      timer.unref?.();

      stream.on('data', (chunk: Buffer | string) => {
        if (settled) return;
        const chunkText = chunk.toString('utf-8');
        const chunkBytes = Buffer.byteLength(chunkText, 'utf8');
        accumulatedBytes += chunkBytes;
        if (accumulatedBytes > maxAccumulatedBytes) {
          droppedEvents += 1;
          try {
            (stream as unknown as { destroy(): void }).destroy();
          } catch {}
          finish('limit', false);
          return;
        }
        if (chunkBytes > maxFrameBytes || frameBuffer.length + chunkText.length > maxFrameBytes) {
          droppedFrames += 1;
          droppedEvents += 1;
          frameBuffer = '';
          return;
        }
        frameBuffer += chunkText;
        const frames = frameBuffer.split(/\r?\n/);
        frameBuffer = frames.pop() ?? '';
        for (const frame of frames) {
          const text = frame.trim();
          if (!text) continue;
          try {
            const parsed = JSON.parse(text) as Record<string, unknown>;
            collected.push(normalizeDockerEvent(parsed));
          } catch {
            droppedFrames += 1;
            droppedEvents += 1;
          }
          if (collected.length >= limit) {
            (stream as unknown as { destroy(): void }).destroy();
            finish('limit', false);
            return;
          }
        }
      });

      stream.on('end', () => {
        ended = true;
        if (frameBuffer.trim()) {
          if (frameBuffer.length > maxFrameBytes) {
            droppedFrames += 1;
            droppedEvents += 1;
          } else {
            try {
              collected.push(
                normalizeDockerEvent(JSON.parse(frameBuffer.trim()) as Record<string, unknown>)
              );
            } catch {
              droppedFrames += 1;
              droppedEvents += 1;
            }
          }
        }
        finish('complete', true);
      });
      stream.on('error', (_err) => {
        if (settled) return;
        reject(
          new DockerEngineError('Docker event stream interrupted', 'EVENT_STREAM_INTERRUPTED')
        );
      });
      stream.on('close', () => {
        clearTimeout(timer);
        if (!ended && !settled) finish('close', false);
      });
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
