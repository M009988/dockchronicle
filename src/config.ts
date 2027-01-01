/**
 * DockChronicle configuration.
 *
 * Docker daemon access is highly privileged. This configuration surface is
 * intentionally narrow: local Unix socket / Windows named pipe by default,
 * explicit TLS only where configured, and never an unauthenticated remote TCP
 * endpoint. See docs/SECURITY_MODEL.md and docs/THREAT_MODEL.md.
 */

import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

export type SecurityProfile = 'local-direct' | 'hardened';

export interface DockerTlsConfig {
  ca?: string;
  cert?: string;
  key?: string;
}

export interface DockerEndpointConfig {
  /** Unix socket path (default `/var/run/docker.sock`). */
  socketPath?: string;
  /** Windows Docker named pipe (e.g. `\\.\pipe\docker_engine`). */
  namedPipe?: string;
  /** Hardened profile requires an explicitly configured filtered proxy socket. */
  hardenedProxySocket?: string;
  /** Explicit remote host, allowed only with TLS. */
  host?: string;
  /** Remote Docker HTTPS port. */
  port?: number;
  /** Explicit TLS configuration. Mutually exclusive with unauthenticated TCP. */
  tls?: DockerTlsConfig;
}

export interface OutputBounds {
  maxLogLines: number;
  maxLogBytes: number;
  maxEventLines: number;
}

export interface StreamTimeoutConfig {
  logMs: number;
  eventsMs: number;
}

export interface StorageConfig {
  recordEvents: boolean;
  dbPath: string;
  retentionDays: number;
  maxDbBytes: number;
  /** Refuse writes instead of exceeding maxDbBytes when the limit cannot be enforced. */
  strictStorageLimit?: boolean;
}

export interface DockChronicleConfig {
  endpoint: DockerEndpointConfig;
  securityProfile: SecurityProfile;
  requestTimeoutMs: number;
  bounds: OutputBounds;
  streamTimeouts: StreamTimeoutConfig;
  storage: StorageConfig;
}

export const defaultConfig: DockChronicleConfig = {
  endpoint: { socketPath: '/var/run/docker.sock' },
  securityProfile: 'local-direct',
  requestTimeoutMs: 10_000,
  bounds: { maxLogLines: 200, maxLogBytes: 64 * 1024, maxEventLines: 200 },
  streamTimeouts: { logMs: 5000, eventsMs: 5000 },
  storage: {
    recordEvents: false,
    dbPath: join(homedir(), '.local', 'share', 'dockchronicle', 'dockchronicle.db'),
    retentionDays: 30,
    maxDbBytes: 256 * 1024 * 1024,
    strictStorageLimit: false,
  },
};

function hasRemoteTcp(endpoint: DockerEndpointConfig): boolean {
  return !!endpoint.host && !endpoint.tls;
}

function positiveInteger(value: string | undefined, fallback: number, name: string): number {
  if (value === undefined) return fallback;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    throw new Error(`${name} must be a positive integer`);
  }
  return parsed;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): DockChronicleConfig {
  const dockerHost = env.DOCKER_HOST;
  if (
    dockerHost &&
    !dockerHost.startsWith('unix://') &&
    !dockerHost.startsWith('npipe://') &&
    !dockerHost.startsWith('tcp://') &&
    !dockerHost.startsWith('https://')
  ) {
    throw new Error(
      'Unsupported DOCKER_HOST scheme. Use unix://, npipe://, tcp://, or https:// Docker endpoints.'
    );
  }
  const remoteTcp = dockerHost?.match(/^(?:tcp|https):\/\/([^:/]+|\[[^\]]+\])(?::(\d+))?/i);
  const certPath = env.DOCKER_CERT_PATH;
  const tlsEnabled = env.DOCKER_TLS_VERIFY === '1' && !!certPath;
  const tls = tlsEnabled
    ? {
        ca: `${certPath}/ca.pem`,
        cert: `${certPath}/cert.pem`,
        key: `${certPath}/key.pem`,
      }
    : dockerHost?.startsWith('https://')
      ? {}
      : undefined;

  if (remoteTcp && !tls) {
    throw new Error(
      'Refusing to start: unauthenticated remote Docker endpoint. Configure a local Unix socket, Windows named pipe, or explicit TLS.'
    );
  }

  const socketPath =
    env.DOCKER_SOCKET ??
    (dockerHost?.startsWith('unix://') ? dockerHost.replace(/^unix:\/\//, '') : undefined) ??
    (!remoteTcp ? defaultConfig.endpoint.socketPath : undefined);
  const namedPipe =
    env.DOCKER_NAMED_PIPE ??
    (dockerHost?.startsWith('npipe://') ? dockerHost.replace(/^npipe:\/\//, '') : undefined);
  const profile =
    (env.DOCKCHRONICLE_SECURITY_PROFILE as SecurityProfile | undefined) ?? 'local-direct';
  if (profile !== 'local-direct' && profile !== 'hardened') {
    throw new Error('DOCKCHRONICLE_SECURITY_PROFILE must be local-direct or hardened');
  }
  if (profile === 'hardened' && !env.DOCKCHRONICLE_FILTERED_DOCKER_SOCKET) {
    throw new Error(
      'Hardened profile requires DOCKCHRONICLE_FILTERED_DOCKER_SOCKET pointing to a read-only filtered Docker proxy'
    );
  }

  const endpoint: DockerEndpointConfig = {};
  if (profile === 'hardened') {
    endpoint.hardenedProxySocket = env.DOCKCHRONICLE_FILTERED_DOCKER_SOCKET;
  }
  if (namedPipe) endpoint.namedPipe = namedPipe;
  else if (socketPath) endpoint.socketPath = socketPath;
  if (remoteTcp) {
    endpoint.host = remoteTcp[1];
    endpoint.port = remoteTcp[2] ? Number(remoteTcp[2]) : 2376;
  }
  if (tls) endpoint.tls = tls;

  // Fail closed: never allow an unauthenticated remote TCP endpoint.
  if (hasRemoteTcp(endpoint)) {
    throw new Error(
      'Refusing to start: unauthenticated remote TCP Docker endpoint. Configure a local Unix socket, Windows named pipe, or explicit TLS.'
    );
  }

  return {
    endpoint,
    securityProfile: profile,
    requestTimeoutMs: positiveInteger(
      env.DOCKCHRONICLE_REQUEST_TIMEOUT_MS,
      defaultConfig.requestTimeoutMs,
      'DOCKCHRONICLE_REQUEST_TIMEOUT_MS'
    ),
    streamTimeouts: {
      logMs: positiveInteger(
        env.DOCKCHRONICLE_LOG_STREAM_TIMEOUT_MS,
        defaultConfig.streamTimeouts.logMs,
        'DOCKCHRONICLE_LOG_STREAM_TIMEOUT_MS'
      ),
      eventsMs: positiveInteger(
        env.DOCKCHRONICLE_EVENT_STREAM_TIMEOUT_MS,
        defaultConfig.streamTimeouts.eventsMs,
        'DOCKCHRONICLE_EVENT_STREAM_TIMEOUT_MS'
      ),
    },
    bounds: {
      maxLogLines: Math.min(
        positiveInteger(
          env.DOCKCHRONICLE_MAX_LOG_LINES,
          defaultConfig.bounds.maxLogLines,
          'DOCKCHRONICLE_MAX_LOG_LINES'
        ),
        5000
      ),
      maxLogBytes: Math.min(
        positiveInteger(
          env.DOCKCHRONICLE_MAX_LOG_BYTES,
          defaultConfig.bounds.maxLogBytes,
          'DOCKCHRONICLE_MAX_LOG_BYTES'
        ),
        1024 * 1024
      ),
      maxEventLines: Math.min(
        positiveInteger(
          env.DOCKCHRONICLE_MAX_EVENT_LINES,
          defaultConfig.bounds.maxEventLines,
          'DOCKCHRONICLE_MAX_EVENT_LINES'
        ),
        500
      ),
    },
    storage: {
      recordEvents: env.DOCKCHRONICLE_RECORD_EVENTS === '1',
      dbPath:
        env.DOCKCHRONICLE_DB_PATH ??
        join(homedir(), '.local', 'share', 'dockchronicle', 'dockchronicle.db'),
      retentionDays: positiveInteger(
        env.DOCKCHRONICLE_RETENTION_DAYS,
        defaultConfig.storage.retentionDays,
        'DOCKCHRONICLE_RETENTION_DAYS'
      ),
      maxDbBytes: positiveInteger(
        env.DOCKCHRONICLE_MAX_DB_BYTES,
        defaultConfig.storage.maxDbBytes,
        'DOCKCHRONICLE_MAX_DB_BYTES'
      ),
      strictStorageLimit:
        env.DOCKCHRONICLE_STRICT_STORAGE_LIMIT === '1' ||
        env.DOCKCHRONICLE_STRICT_STORAGE_LIMIT === 'true',
    },
  };
}

export interface ResolvedDockerOptions {
  socketPath?: string;
  host?: string;
  port?: number;
  protocol?: 'https';
  ca?: string;
  cert?: string;
  key?: string;
  timeout?: number;
  logStreamTimeoutMs?: number;
  eventStreamTimeoutMs?: number;
}

function readTlsFile(path: string): string {
  try {
    return readFileSync(path, 'utf8');
  } catch (error) {
    throw new Error(
      `Unable to read Docker TLS file ${path}: ${error instanceof Error ? error.message : String(error)}`
    );
  }
}

export function resolveDockerOptions(config: DockChronicleConfig): ResolvedDockerOptions {
  const opts: ResolvedDockerOptions = {
    timeout: config.requestTimeoutMs,
    logStreamTimeoutMs: config.streamTimeouts.logMs,
    eventStreamTimeoutMs: config.streamTimeouts.eventsMs,
  };
  if (config.endpoint.hardenedProxySocket) {
    opts.socketPath = config.endpoint.hardenedProxySocket;
  } else if (config.endpoint.namedPipe) {
    opts.host = `npipe://${config.endpoint.namedPipe}`;
  } else if (config.endpoint.socketPath) {
    opts.socketPath = config.endpoint.socketPath;
  } else if (config.endpoint.host) {
    opts.host = config.endpoint.host;
    opts.port = config.endpoint.port;
    opts.protocol = 'https';
  }
  if (config.endpoint.tls) {
    if (config.endpoint.tls.ca) opts.ca = readTlsFile(config.endpoint.tls.ca);
    if (config.endpoint.tls.cert) opts.cert = readTlsFile(config.endpoint.tls.cert);
    if (config.endpoint.tls.key) opts.key = readTlsFile(config.endpoint.tls.key);
  }
  return opts;
}
