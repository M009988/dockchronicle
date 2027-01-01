/**
 * DockChronicle configuration.
 *
 * Docker daemon access is highly privileged. This configuration surface is
 * intentionally narrow: local Unix socket / Windows named pipe by default,
 * explicit TLS only where configured, and never an unauthenticated remote TCP
 * endpoint. See docs/SECURITY_MODEL.md and docs/THREAT_MODEL.md.
 */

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
  /** Explicit TLS configuration. Mutually exclusive with unauthenticated TCP. */
  tls?: DockerTlsConfig;
}

export interface OutputBounds {
  maxLogLines: number;
  maxLogBytes: number;
  maxEventLines: number;
}

export interface DockChronicleConfig {
  endpoint: DockerEndpointConfig;
  securityProfile: SecurityProfile;
  requestTimeoutMs: number;
  bounds: OutputBounds;
}

export const defaultConfig: DockChronicleConfig = {
  endpoint: { socketPath: '/var/run/docker.sock' },
  securityProfile: 'local-direct',
  requestTimeoutMs: 10_000,
  bounds: { maxLogLines: 200, maxLogBytes: 64 * 1024, maxEventLines: 200 },
};

function hasRemoteTcp(endpoint: DockerEndpointConfig): boolean {
  return !endpoint.socketPath && !endpoint.namedPipe && !endpoint.tls;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): DockChronicleConfig {
  if (env.DOCKER_HOST && /^tcp:/i.test(env.DOCKER_HOST)) {
    throw new Error(
      'Refusing to start: unauthenticated remote TCP Docker endpoint. Configure a local Unix socket, Windows named pipe, or explicit TLS.',
    );
  }

  const socketPath = env.DOCKER_SOCKET ?? env.DOCKER_HOST?.replace(/^unix:\/\//, '') ?? defaultConfig.endpoint.socketPath;
  const namedPipe = env.DOCKER_NAMED_PIPE ?? defaultConfig.endpoint.namedPipe;
  const profile = (env.DOCKCHRONICLE_SECURITY_PROFILE as SecurityProfile | undefined) ?? 'local-direct';

  const endpoint: DockerEndpointConfig = {};
  if (namedPipe) endpoint.namedPipe = namedPipe;
  else if (socketPath) endpoint.socketPath = socketPath;

  // Fail closed: never allow an unauthenticated remote TCP endpoint.
  if (hasRemoteTcp(endpoint)) {
    throw new Error(
      'Refusing to start: unauthenticated remote TCP Docker endpoint. Configure a local Unix socket, Windows named pipe, or explicit TLS.',
    );
  }

  return {
    endpoint,
    securityProfile: profile,
    requestTimeoutMs: Number(env.DOCKCHRONICLE_REQUEST_TIMEOUT_MS ?? defaultConfig.requestTimeoutMs),
    bounds: {
      maxLogLines: Number(env.DOCKCHRONICLE_MAX_LOG_LINES ?? defaultConfig.bounds.maxLogLines),
      maxLogBytes: Number(env.DOCKCHRONICLE_MAX_LOG_BYTES ?? defaultConfig.bounds.maxLogBytes),
      maxEventLines: Number(env.DOCKCHRONICLE_MAX_EVENT_LINES ?? defaultConfig.bounds.maxEventLines),
    },
  };
}

export type ResolvedDockerOptions = {
  socketPath?: string;
  host?: string;
  ca?: string;
  cert?: string;
  key?: string;
};

export function resolveDockerOptions(config: DockChronicleConfig): ResolvedDockerOptions {
  const opts: ResolvedDockerOptions = {};
  if (config.endpoint.namedPipe) {
    opts.host = `npipe://${config.endpoint.namedPipe}`;
  } else if (config.endpoint.socketPath) {
    opts.socketPath = config.endpoint.socketPath;
  }
  if (config.endpoint.tls) {
    opts.ca = config.endpoint.tls.ca;
    opts.cert = config.endpoint.tls.cert;
    opts.key = config.endpoint.tls.key;
  }
  return opts;
}