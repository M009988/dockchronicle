/**
 * Dockerode-backed DockerEngine implementation.
 *
 * Connects to a local Docker endpoint (Unix socket or Windows named pipe),
 * negotiates API compatibility, and exposes the read-oriented DockerEngine
 * interface. Never shells out to the Docker CLI.
 */

import Docker from 'dockerode';
import { Readable } from 'node:stream';
import type { ReadableStream as WebReadableStream } from 'node:stream/web';
import type {
  ContainerSummary,
  ContainerInspection,
  DockerEnvironment,
  DockerEvent,
  DockerEventCollection,
  ResourceSample,
  LogOptions,
  LogOutput,
  RecentEventsOptions,
  DockerMount,
} from '../models/index.js';
import { DockerEngineError, type DockerEngine, type DockerApiNegotiation } from './engine.js';
import { isSecretEnvName, redactCredentials, redactLogLine, stripAnsi } from '../util/redaction.js';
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
      payloadLength < 0 ||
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

interface LogStreamLike {
  on(event: string, listener: (chunk?: Buffer | string) => void): unknown;
  off(event: string, listener: (chunk?: Buffer | string) => void): unknown;
  destroy(): void;
}

const LOG_SLICE_BYTES = 32 * 1024;

function fitUtf8(value: string, maxBytes: number): string {
  const encoder = new TextEncoder();
  if (encoder.encode(value).length <= maxBytes) return value;
  let low = 0;
  let high = value.length;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (encoder.encode(value.slice(0, mid)).length <= maxBytes) low = mid;
    else high = mid - 1;
  }
  return value.slice(0, low);
}

function buildBoundedText(
  content: string,
  truncated: boolean,
  maxBytes: number,
  lines: number,
  bytes: number
): string {
  if (!truncated) {
    return fitUtf8(content, maxBytes);
  }
  const encoder = new TextEncoder();
  let safe = fitUtf8(content, maxBytes);
  const notice = `\n... [output bounded: ${lines} lines, ${bytes} bytes; truncated]`;
  const remaining = maxBytes - encoder.encode(safe).length;
  if (remaining > 0) {
    const marker =
      encoder.encode(notice).length <= remaining ? notice : fitUtf8('... [truncated]', remaining);
    safe += marker;
  }
  return fitUtf8(safe, maxBytes);
}

function createBoundedLogCollector(maxLines: number, maxBytes: number) {
  const kept: string[] = [];
  let pending = '';
  let bytes = 0;
  let truncated = false;
  let endsWithNewline = false;

  const pushLine = (line: string) => {
    const separator = kept.length > 0 ? 1 : 0;
    kept.push(line);
    bytes += separator + Buffer.byteLength(line, 'utf8');
  };

  const addLine = (line: string): boolean => {
    if (truncated) return true;
    const separator = kept.length > 0 ? 1 : 0;
    if (kept.length >= maxLines || bytes + separator + Buffer.byteLength(line, 'utf8') > maxBytes) {
      truncated = true;
      return true;
    }
    pushLine(line);
    return false;
  };

  const processText = (text: string): boolean => {
    if (truncated) return true;
    if (text.length === 0) return false;
    pending += text;
    let start = 0;
    let index = pending.indexOf('\n');
    while (index !== -1) {
      const raw = pending.slice(start, index);
      start = index + 1;
      if (Buffer.byteLength(raw, 'utf8') > maxBytes) {
        truncated = true;
        const budget = maxBytes - bytes - (kept.length > 0 ? 1 : 0);
        if (budget > 0) pushLine(fitUtf8(redactLogLine(raw), budget));
        return true;
      }
      if (addLine(redactLogLine(raw))) return true;
      index = pending.indexOf('\n', start);
    }
    pending = pending.slice(start);
    endsWithNewline = pending === '';
    if (Buffer.byteLength(pending, 'utf8') > maxBytes) {
      truncated = true;
      const budget = maxBytes - bytes - (kept.length > 0 ? 1 : 0);
      if (budget > 0) pushLine(fitUtf8(redactLogLine(pending), budget));
      return true;
    }
    return false;
  };

  const flushPending = (): boolean => {
    if (truncated || pending === '') return truncated;
    if (Buffer.byteLength(pending, 'utf8') > maxBytes) {
      truncated = true;
      const budget = maxBytes - bytes - (kept.length > 0 ? 1 : 0);
      if (budget > 0) pushLine(fitUtf8(redactLogLine(pending), budget));
      return true;
    }
    if (addLine(redactLogLine(pending))) {
      endsWithNewline = false;
      return true;
    }
    pending = '';
    endsWithNewline = false;
    return false;
  };

  return {
    feed: processText,
    flushPending,
    markTruncated: () => {
      truncated = true;
    },
    isTruncated: () => truncated,
    finishText: () => {
      const content = kept.join('\n');
      const finalContent =
        !truncated && endsWithNewline && bytes < maxBytes ? `${content}\n` : content;
      return buildBoundedText(finalContent, truncated, maxBytes, kept.length, bytes);
    },
  };
}

async function collectDockerLogStream(
  value: Buffer | NodeJS.ReadableStream | WebReadableStream<Uint8Array>,
  maxLines: number,
  maxBytes: number,
  timeoutMs = 5000
): Promise<{
  text: string;
  truncated: boolean;
  complete: boolean;
  reason: 'complete' | 'truncated' | 'timeout' | 'error' | 'close';
}> {
  let source: Buffer | NodeJS.ReadableStream;
  if (Buffer.isBuffer(value)) {
    source = value;
  } else if (typeof (value as WebReadableStream<Uint8Array>).getReader === 'function') {
    source = Readable.fromWeb(value as WebReadableStream<Uint8Array>);
  } else {
    source = value as NodeJS.ReadableStream;
  }

  if (Buffer.isBuffer(source)) {
    const collector = createBoundedLogCollector(maxLines, maxBytes);
    const decoder = new TextDecoder('utf-8', { fatal: false, ignoreBOM: false });

    let offset = 0;
    let valid = source.length >= 8;
    if (valid) {
      while (offset + 8 <= source.length) {
        const streamType = source[offset];
        const payloadLength = source.readUInt32BE(offset + 4);
        if (
          (streamType !== 0 && streamType !== 1 && streamType !== 2) ||
          payloadLength < 0 ||
          offset + 8 + payloadLength > source.length
        ) {
          valid = false;
          break;
        }
        offset += 8 + payloadLength;
      }
      if (valid && offset !== source.length) valid = false;
    }

    if (valid) {
      offset = 0;
      while (offset + 8 <= source.length && !collector.isTruncated()) {
        const payloadLength = source.readUInt32BE(offset + 4);
        const payload = source.subarray(offset + 8, offset + 8 + payloadLength);
        for (let i = 0; i < payload.length && !collector.isTruncated(); i += LOG_SLICE_BYTES) {
          const slice = payload.subarray(i, Math.min(payload.length, i + LOG_SLICE_BYTES));
          const decoded = decoder.decode(slice, { stream: true });
          if (decoded) collector.feed(decoded);
        }
        offset += 8 + payloadLength;
      }
      const tail = decoder.decode();
      if (tail && !collector.isTruncated()) collector.feed(tail);
      collector.flushPending();
    } else {
      const decoder2 = new TextDecoder('utf-8', { fatal: false, ignoreBOM: false });
      for (let i = 0; i < source.length && !collector.isTruncated(); i += LOG_SLICE_BYTES) {
        const slice = source.subarray(i, Math.min(source.length, i + LOG_SLICE_BYTES));
        const decoded = decoder2.decode(slice, { stream: true });
        if (decoded) collector.feed(decoded);
      }
      const tail = decoder2.decode();
      if (tail && !collector.isTruncated()) collector.feed(tail);
      collector.flushPending();
    }

    const truncated = collector.isTruncated();
    return {
      text: collector.finishText(),
      truncated,
      complete: !truncated,
      reason: truncated ? 'truncated' : 'complete',
    };
  }

  const stream = source as unknown as LogStreamLike;

  const MAX_DEMUX_BUFFER = 4 * 1024 * 1024;

  type FrameParse = { frameEnd: number; payloadStart: number } | 'plain' | 'incomplete';

  function parseLogFrame(buffer: Buffer): FrameParse {
    if (buffer.length < 8) return 'incomplete';
    const streamType = buffer[0];
    const payloadLength = buffer.readUInt32BE(4);
    if (streamType !== 0 && streamType !== 1 && streamType !== 2) return 'plain';
    const frameEnd = 8 + payloadLength;
    if (frameEnd > buffer.length) return 'incomplete';
    return { frameEnd, payloadStart: 8 };
  }

  return new Promise((resolve) => {
    const decoder = new TextDecoder('utf-8', { fatal: false, ignoreBOM: false });
    const collector = createBoundedLogCollector(maxLines, maxBytes);
    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    let pending = Buffer.alloc(0);
    let multiplexed: boolean | undefined;

    const destroyStream = () => {
      try {
        stream.destroy();
      } catch {}
    };

    const detachListeners = () => {
      stream.off('data', onData);
      stream.off('end', onEnd);
      stream.off('close', onClose);
      stream.off('error', onError);
    };

    const finish = (
      reason: 'complete' | 'truncated' | 'timeout' | 'error' | 'close' = 'complete'
    ) => {
      if (settled) return;
      settled = true;
      if (timer) {
        clearTimeout(timer);
        timer = undefined;
      }
      detachListeners();
      const truncated = collector.isTruncated();
      resolve({
        text: collector.finishText(),
        truncated,
        complete: reason === 'complete' && !truncated,
        reason: truncated && reason === 'complete' ? 'truncated' : reason,
      });
    };

    const processText = (text: string): boolean => {
      if (collector.isTruncated()) return true;
      if (collector.feed(text)) {
        detachListeners();
        destroyStream();
        finish('truncated');
        return true;
      }
      return false;
    };

    const feedPlain = (buffer: Buffer): void => {
      for (let offset = 0; offset < buffer.length; offset += LOG_SLICE_BYTES) {
        if (settled || collector.isTruncated()) return;
        const slice = buffer.subarray(offset, Math.min(buffer.length, offset + LOG_SLICE_BYTES));
        const decoded = decoder.decode(slice, { stream: true });
        if (decoded && processText(decoded)) return;
      }
    };

    const feedPayload = (payload: Buffer): void => {
      const decoded = decoder.decode(payload, { stream: true });
      if (decoded) processText(decoded);
    };

    const feedChunk = (buffer: Buffer): void => {
      if (settled || collector.isTruncated()) return;
      if (multiplexed === false) {
        feedPlain(buffer);
        return;
      }
      let data = pending.length > 0 ? Buffer.concat([pending, buffer]) : buffer;
      pending = Buffer.alloc(0);
      if (multiplexed === undefined) {
        if (data.length < 8) {
          pending = data;
          return;
        }
        const parsed = parseLogFrame(data);
        if (parsed === 'plain') {
          multiplexed = false;
          feedPlain(data);
          return;
        }
        if (parsed === 'incomplete') {
          if (data.length > MAX_DEMUX_BUFFER) {
            multiplexed = false;
            feedPlain(data);
            return;
          }
          pending = data;
          return;
        }
        multiplexed = true;
      }
      for (;;) {
        const parsed = parseLogFrame(data);
        if (parsed === 'plain') {
          multiplexed = false;
          feedPlain(data);
          return;
        }
        if (parsed === 'incomplete') {
          pending = data;
          if (data.length > MAX_DEMUX_BUFFER) {
            multiplexed = false;
            feedPlain(data);
            pending = Buffer.alloc(0);
          }
          return;
        }
        feedPayload(data.subarray(parsed.payloadStart, parsed.frameEnd));
        data = data.subarray(parsed.frameEnd);
        if (settled || collector.isTruncated()) return;
      }
    };

    const flushPending = (): void => {
      if (pending.length > 0) {
        feedPlain(pending);
        pending = Buffer.alloc(0);
      }
    };

    function onData(chunk: Buffer | string = ''): void {
      if (settled || collector.isTruncated()) return;
      feedChunk(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf-8'));
    }

    function onEnd(): void {
      if (settled) return;
      flushPending();
      const tail = decoder.decode();
      if (tail) {
        if (processText(tail)) return;
      }
      collector.flushPending();
      finish(collector.isTruncated() ? 'truncated' : 'complete');
    }

    function onClose(): void {
      if (settled) return;
      flushPending();
      collector.flushPending();
      finish(collector.isTruncated() ? 'truncated' : 'close');
    }

    function onError(): void {
      if (settled) return;
      flushPending();
      const tail = decoder.decode();
      if (tail) {
        processText(tail);
      }
      collector.flushPending();
      finish('error');
    }

    stream.on('data', onData);
    stream.on('end', onEnd);
    stream.on('close', onClose);
    stream.on('error', onError);

    timer = setTimeout(() => {
      if (settled) return;
      flushPending();
      if (!collector.isTruncated()) collector.flushPending();
      collector.markTruncated();
      destroyStream();
      finish('timeout');
    }, timeoutMs);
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
  private readonly logStreamTimeoutMs: number;
  private readonly eventStreamTimeoutMs: number;

  constructor(opts: ResolvedDockerOptions) {
    this.docker = new Docker(opts as Docker.DockerOptions);
    this.logStreamTimeoutMs = opts.logStreamTimeoutMs ?? 5000;
    this.eventStreamTimeoutMs = opts.eventStreamTimeoutMs ?? 5000;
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

    const collected = await collectDockerLogStream(
      raw,
      maxLines,
      maxBytes,
      opts?.timeoutMs ?? this.logStreamTimeoutMs
    );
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

  async recentEvents(opts?: RecentEventsOptions): Promise<DockerEventCollection> {
    if (this.closed) throw new DockerEngineError('Docker engine is closed', 'CLOSED');

    const limit = Math.max(1, opts?.limit ?? 200);
    // Must exceed the journal's 64 KiB attribute limit plus JSON/id/time
    // overhead, so events storage can accept are not dropped by framing.
    const maxFrameBytes = 128 * 1024;
    const idleTimeoutMs = Math.max(1, opts?.timeoutMs ?? this.eventStreamTimeoutMs);
    const reconnect = opts?.reconnect ?? true;
    const maxReconnectAttempts = Math.max(0, opts?.maxReconnectAttempts ?? 5);
    const baseReconnectDelayMs = Math.max(0, opts?.baseReconnectDelayMs ?? 250);
    const maxReconnectDelayMs = Math.max(baseReconnectDelayMs, opts?.maxReconnectDelayMs ?? 5000);

    const collected: DockerEvent[] = [];
    const seen = new Set<string>();
    let droppedFrames = 0;
    let droppedEvents = 0;
    let accumulatedBytes = 0;
    let reconnectAttempts = 0;
    let lastEventNano: number | undefined;
    let lastEventTimeMs: number | undefined;

    const dedupeKey = (event: DockerEvent): string =>
      JSON.stringify([
        event.time_nano ?? event.time ?? null,
        event.type,
        event.action,
        event.actor?.id ?? null,
        event.attributes,
        event.actor?.attributes ?? null,
      ]);

    const ingest = (parsed: Record<string, unknown>): 'accepted' | 'duplicate' | 'limit' => {
      if (collected.length >= limit) return 'limit';
      const event = normalizeDockerEvent(parsed);
      const key = dedupeKey(event);
      if (seen.has(key)) return 'duplicate';
      seen.add(key);
      collected.push(event);
      if (event.time_nano !== undefined) lastEventNano = event.time_nano;
      else if (event.time) {
        const timestamp = Date.parse(event.time);
        if (Number.isFinite(timestamp)) lastEventTimeMs = timestamp;
      }
      return 'accepted';
    };

    type AttemptOutcome = 'complete' | 'limit' | 'timeout' | 'close' | 'error';

    const collectAttempt = async (
      since: string | undefined,
      until: string | undefined
    ): Promise<{ outcome: AttemptOutcome; error?: Error }> => {
      let stream: NodeJS.ReadableStream;
      try {
        stream = await this.docker.getEvents({
          since: toDockerEventTimestamp(since),
          until: toDockerEventTimestamp(until),
        });
      } catch (error) {
        return { outcome: 'error', error: error as Error };
      }

      return new Promise((resolve) => {
        let frameBuffer = Buffer.alloc(0);
        let oversized = false;
        let settled = false;
        let timer: NodeJS.Timeout | undefined;

        const finish = (outcome: AttemptOutcome) => {
          if (settled) return;
          settled = true;
          if (timer) clearTimeout(timer);
          timer = undefined;
          // process leftover frameBuffer
          const leftover = frameBuffer;
          frameBuffer = Buffer.alloc(0);
          const text = leftover.toString('utf-8').trim();
          if (text) {
            if (oversized) {
              droppedFrames += 1;
              droppedEvents += 1;
            } else {
              try {
                const parsed = JSON.parse(text);
                if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed))
                  throw new Error('not object');
                const obj = parsed as Record<string, unknown>;
                if (typeof obj.Type !== 'string' || typeof obj.Action !== 'string')
                  throw new Error('missing');
                if (ingest(obj) === 'limit') outcome = 'limit';
              } catch {
                droppedFrames += 1;
                droppedEvents += 1;
              }
            }
          }
          try {
            (stream as unknown as { destroy?(): void }).destroy?.();
          } catch {}
          stream.removeAllListeners();
          resolve({ outcome });
        };

        const resetTimer = () => {
          if (timer) clearTimeout(timer);
          timer = setTimeout(() => {
            try {
              (stream as unknown as { destroy?(): void }).destroy?.();
            } catch {}
            finish('timeout');
          }, idleTimeoutMs);
        };
        resetTimer();

        const handleFrame = (value: Buffer) => {
          if (settled) return;
          const t = value.toString('utf-8').trim();
          if (!t) return;
          let parsed: unknown;
          try {
            parsed = JSON.parse(t);
          } catch {
            droppedFrames += 1;
            droppedEvents += 1;
            return;
          }
          if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
            droppedFrames += 1;
            droppedEvents += 1;
            return;
          }
          const obj = parsed as Record<string, unknown>;
          if (typeof obj.Type !== 'string' || typeof obj.Action !== 'string') {
            droppedFrames += 1;
            droppedEvents += 1;
            return;
          }
          if (ingest(obj) === 'limit') {
            try {
              (stream as unknown as { destroy?(): void }).destroy?.();
            } catch {}
            finish('limit');
          }
        };

        const feedBuffer = (chunk: Buffer): void => {
          if (settled) return;
          let data = chunk;
          if (oversized) {
            // The oversized frame was already counted when it was detected;
            // discard bytes through its terminating newline.
            const newline = data.indexOf(0x0a);
            if (newline === -1) return;
            oversized = false;
            data = data.subarray(newline + 1);
          }
          if (frameBuffer.length > 0) {
            data = Buffer.concat([frameBuffer, data]);
            frameBuffer = Buffer.alloc(0);
          }
          let start = 0;
          let index = data.indexOf(0x0a, start);
          while (index !== -1) {
            let line = data.subarray(start, index);
            if (line.length > 0 && line[line.length - 1] === 0x0d)
              line = line.subarray(0, line.length - 1);
            if (line.length > maxFrameBytes) {
              droppedFrames += 1;
              droppedEvents += 1;
            } else {
              handleFrame(line);
            }
            if (settled) return;
            start = index + 1;
            index = data.indexOf(0x0a, start);
          }
          const rest = data.subarray(start);
          if (rest.length > maxFrameBytes) {
            // Drop the incomplete frame immediately so a huge unterminated
            // line cannot grow memory without bound; it is counted once when
            // the frame is abandoned.
            droppedFrames += 1;
            droppedEvents += 1;
            frameBuffer = Buffer.alloc(0);
            oversized = true;
          } else {
            oversized = false;
            frameBuffer = rest;
          }
        };

        stream.on('data', (chunk: Buffer | string) => {
          if (settled) return;
          resetTimer();
          if (Buffer.isBuffer(chunk)) accumulatedBytes += chunk.length;
          else accumulatedBytes += Buffer.byteLength(chunk, 'utf-8');
          feedBuffer(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf-8'));
        });

        stream.on('end', () => finish('complete'));
        stream.on('error', () => finish('error'));
        stream.on('close', () => finish('close'));
      });
    };

    const toEpochMs = (value: string | undefined): number | undefined => {
      if (!value) return undefined;
      if (/^\d+$/.test(value)) return Number(value) * 1000;
      const parsed = Date.parse(value);
      return Number.isFinite(parsed) ? parsed : undefined;
    };

    let attemptSince: string | undefined = opts?.since;
    let attemptUntil: string | undefined = opts?.until;
    let reconnectsUsed = 0;

    while (true) {
      const attempt = await collectAttempt(attemptSince, attemptUntil);
      if (
        attempt.outcome === 'complete' ||
        attempt.outcome === 'limit' ||
        attempt.outcome === 'timeout'
      ) {
        return {
          events: collected.slice(0, limit),
          complete: attempt.outcome === 'complete',
          dropped_frames: droppedFrames,
          dropped_events: droppedEvents,
          reason:
            attempt.outcome === 'complete'
              ? 'complete'
              : attempt.outcome === 'limit'
                ? 'limit'
                : 'timeout',
          max_events: limit,
          accumulated_bytes: accumulatedBytes,
          ...(reconnectAttempts > 0 ? { reconnect_attempts: reconnectAttempts } : {}),
        };
      }

      if (attempt.outcome === 'close' && !reconnect) {
        return {
          events: collected.slice(0, limit),
          complete: false,
          dropped_frames: droppedFrames,
          dropped_events: droppedEvents,
          reason: 'close',
          max_events: limit,
          accumulated_bytes: accumulatedBytes,
          ...(reconnectAttempts > 0 ? { reconnect_attempts: reconnectAttempts } : {}),
        };
      }
      if (attempt.outcome === 'error' && !reconnect) {
        throw (
          attempt.error ??
          new DockerEngineError('Docker event stream interrupted', 'EVENT_STREAM_INTERRUPTED')
        );
      }
      if (reconnectsUsed >= maxReconnectAttempts) {
        return {
          events: collected.slice(0, limit),
          complete: false,
          dropped_frames: droppedFrames,
          dropped_events: droppedEvents,
          reason: 'reconnect_exhausted',
          max_events: limit,
          accumulated_bytes: accumulatedBytes,
          reconnect_attempts: reconnectAttempts,
        };
      }

      reconnectsUsed += 1;
      reconnectAttempts += 1;
      const delay = Math.min(maxReconnectDelayMs, baseReconnectDelayMs * 2 ** (reconnectsUsed - 1));
      if (delay > 0) await new Promise((resolve) => setTimeout(resolve, delay));

      const lastEventMs =
        lastEventNano !== undefined
          ? Math.floor(lastEventNano / 1_000_000)
          : (lastEventTimeMs ?? toEpochMs(opts?.since));
      attemptSince =
        lastEventMs === undefined ? undefined : new Date(lastEventMs - 1000).toISOString();
      attemptUntil = opts?.until;
    }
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
