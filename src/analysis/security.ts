import { realpathSync } from 'node:fs';
import type { ContainerInspection, DockerMount, SecurityFinding } from '../models/index.js';

interface SecurityContext {
  containerId: string;
  containerName?: string;
}

function finding(
  ctx: SecurityContext,
  rule: string,
  severity: SecurityFinding['severity'],
  evidence: string,
  explanation: string,
  remediation: string
): SecurityFinding {
  return {
    rule,
    severity,
    evidence: `${ctx.containerName ?? ctx.containerId}: ${evidence}`,
    explanation,
    remediation,
  };
}

interface NormalizedPath {
  path: string;
  windows: boolean;
  unc: boolean;
  drive?: string;
}

interface SensitiveRoots {
  exact: string[];
  subtrees: string[];
}

const POSIX_TOP_LEVEL = new Set([
  'boot',
  'dev',
  'etc',
  'home',
  'lib',
  'lib64',
  'media',
  'mnt',
  'opt',
  'proc',
  'root',
  'run',
  'sbin',
  'srv',
  'sys',
  'tmp',
  'usr',
  'var',
]);

const POSIX_SENSITIVE_SUBTREES = [
  '/proc',
  '/sys',
  '/dev',
  '/etc',
  '/boot',
  '/var/run',
  '/run',
  '/root',
  '/home',
  '/var/lib/docker',
  '/var/lib/containerd',
  '/etc/docker',
  '/etc/systemd',
  '/lib',
  '/lib64',
  '/bin',
  '/sbin',
  '/usr',
  '/var/log',
];

const POSIX_EXCLUDED_SUBTREES = ['/usr/local'];

const SOCKET_NAMES = ['docker.sock', 'containerd.sock', 'podman.sock', 'crio.sock'];

function resolveSegments(segments: string[]): string[] {
  const resolved: string[] = [];
  for (const segment of segments) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      if (resolved.length > 0) resolved.pop();
      continue;
    }
    resolved.push(segment);
  }
  return resolved;
}

function normalizeWindowsPath(raw: string, unc: boolean): NormalizedPath {
  if (unc) {
    const match = /^\/\/([^/]+)\/([^/]+)(\/.*)?$/.exec(raw);
    if (match) {
      const server = match[1] ?? '';
      const share = match[2] ?? '';
      const tail = resolveSegments((match[3] ?? '').replace(/^\//, '').split('/'));
      const path = `//${server}/${share}${tail.length > 0 ? `/${tail.join('/')}` : ''}`;
      return { path, windows: true, unc: true };
    }
    const segments = resolveSegments(raw.split('/'));
    return {
      path: segments.length > 0 ? `//${segments.join('/')}` : '//',
      windows: true,
      unc: true,
    };
  }

  const driveMatch = /^([A-Za-z]):(?:\/(.*))?$/.exec(raw);
  if (driveMatch) {
    const drive = (driveMatch[1] ?? '').toUpperCase();
    const tail = resolveSegments((driveMatch[2] ?? '').split('/'));
    return {
      path: `${drive}:/${tail.join('/')}`,
      windows: true,
      unc: false,
      drive,
    };
  }

  const segments = resolveSegments(raw.replace(/^\/+/, '').split('/'));
  return { path: `/${segments.join('/')}`, windows: false, unc: false };
}

function isKnownPosixTopLevel(rest: string): boolean {
  const first = rest.split('/')[0] ?? '';
  return POSIX_TOP_LEVEL.has(first);
}

function normalizePath(raw: string): NormalizedPath {
  if (typeof raw !== 'string' || raw === '') return { path: '', windows: false, unc: false };

  const original = raw;
  const withSlashes = original.replace(/\\/g, '/');

  const verbatim = /^\/\/\?\/(.*)$/.exec(withSlashes);
  if (verbatim) {
    const rest = verbatim[1] ?? '';
    if (/^unc\//i.test(rest)) return normalizeWindowsPath(`//${rest.slice(4)}`, true);
    return normalizeWindowsPath(rest, false);
  }

  const uncBackslash = original.startsWith('\\\\');
  const uncForward =
    /^\/\//.test(withSlashes) &&
    !/^\/\/[A-Za-z]:/.test(withSlashes) &&
    !isKnownPosixTopLevel(withSlashes.slice(2));

  if (uncBackslash || uncForward) return normalizeWindowsPath(withSlashes, true);

  if (/^([A-Za-z]):(?:\/|$)/.test(withSlashes)) {
    return normalizeWindowsPath(withSlashes, false);
  }

  const segments = resolveSegments(withSlashes.replace(/^\/+/, '').split('/'));
  return { path: `/${segments.join('/')}`, windows: false, unc: false };
}

function windowsSensitiveRoots(path: string, unc: boolean, drive?: string): SensitiveRoots {
  if (unc) {
    const match = /^\/\/([^/]+)\/([^/]+)/.exec(path);
    const root = (match ? `//${match[1]}/${match[2]}` : path.replace(/\/+$/, '')).toLowerCase();
    return {
      exact: [root],
      subtrees: [
        `${root}/windows`,
        `${root}/windows/system32`,
        `${root}/program files`,
        `${root}/program files (x86)`,
        `${root}/users`,
        `${root}/system32`,
        `${root}/programdata`,
        `${root}/etc`,
        `${root}/var/run`,
        `${root}/run`,
        `${root}/var/lib/docker`,
        `${root}/var/lib/containerd`,
      ],
    };
  }

  const root = `${(drive ?? 'C').toLowerCase()}:/`;
  return {
    exact: [root],
    subtrees: [
      `${root}windows`,
      `${root}windows/system32`,
      `${root}program files`,
      `${root}program files (x86)`,
      `${root}users`,
      `${root}system32`,
      `${root}programdata`,
      `${root}etc`,
      `${root}var/run`,
      `${root}run`,
      `${root}var/lib/docker`,
      `${root}var/lib/containerd`,
    ],
  };
}

function isSensitivePath(raw: string): boolean {
  const normalized = normalizePath(raw);
  if (normalized.path === '') return false;

  if (normalized.windows) {
    const { exact, subtrees } = windowsSensitiveRoots(
      normalized.path,
      normalized.unc,
      normalized.drive
    );
    const cmp = normalized.path.toLowerCase();
    return (
      exact.includes(cmp) ||
      subtrees.some((candidate) => cmp === candidate || cmp.startsWith(`${candidate}/`))
    );
  }

  const path = normalized.path;
  if (path === '/') return true;
  if (POSIX_EXCLUDED_SUBTREES.some((root) => path === root || path.startsWith(`${root}/`))) {
    return false;
  }
  return POSIX_SENSITIVE_SUBTREES.some((root) => path === root || path.startsWith(`${root}/`));
}

function isSocketPath(raw: string): boolean {
  const normalized = normalizePath(raw);
  if (normalized.path === '') return false;
  const base = normalized.path.split('/').pop() ?? '';
  return SOCKET_NAMES.some((name) =>
    normalized.windows ? base.toLowerCase() === name : base === name
  );
}

function isWritableMount(mount: DockerMount): boolean {
  if (mount.read_only === true) return false;
  if (mount.read_only === false) return true;
  return mount.read_write !== false;
}

function mountSource(mount: DockerMount): string {
  return mount.source || mount.name || '';
}

function mountDescription(mount: DockerMount): string {
  const source = mountSource(mount);
  const name = mount.name && mount.name !== mount.source ? ` (name=${mount.name})` : '';
  return `${mount.type ?? 'bind'}:${source}->${mount.destination}${name}`;
}

function looksLikeHostPath(raw: string): boolean {
  if (raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('\\')) return true;
  return /^[A-Za-z]:[\\/]/.test(raw);
}

function resolveExistingHostPath(raw: string): string | undefined {
  if (!looksLikeHostPath(raw)) return undefined;
  try {
    return realpathSync(raw);
  } catch {
    return undefined;
  }
}

const BIND_MODES =
  /^(?:rw|ro|z|Z|rshared|rslaved|rprivate|rbind)(?:,(?:rw|ro|z|Z|rshared|rslaved|rprivate|rbind))*$/;

function parseBindSpec(spec: string): { source: string; destination: string; mode?: string } {
  if (typeof spec !== 'string' || spec === '') return { source: spec, destination: spec };

  let working = spec;
  let mode: string | undefined;
  const lastColon = spec.lastIndexOf(':');
  if (lastColon !== -1) {
    const candidate = spec.slice(lastColon + 1);
    if (BIND_MODES.test(candidate)) {
      mode = candidate;
      working = spec.slice(0, lastColon);
    }
  }

  const slashed = working.replace(/\\/g, '/');
  const isUncSource =
    slashed.startsWith('//') &&
    !/^\/\/[A-Za-z]:/.test(slashed) &&
    !isKnownPosixTopLevel(slashed.slice(2));
  const isDriveSource = /^[A-Za-z]:\//.test(slashed);

  if (isUncSource) {
    const firstSep = slashed.indexOf('/', 2);
    const secondSep = firstSep === -1 ? -1 : slashed.indexOf('/', firstSep + 1);
    if (secondSep !== -1) {
      const separator = slashed.indexOf(':', secondSep + 1);
      if (separator !== -1) {
        return {
          source: working.slice(0, separator),
          destination: working.slice(separator + 1),
          mode,
        };
      }
    }
  }

  if (isDriveSource) {
    const separator = slashed.indexOf(':', 2);
    if (separator !== -1) {
      return {
        source: working.slice(0, separator),
        destination: working.slice(separator + 1),
        mode,
      };
    }
  }

  const separator = slashed.indexOf(':');
  if (separator === -1) return { source: slashed, destination: slashed, mode };
  return {
    source: working.slice(0, separator),
    destination: working.slice(separator + 1),
    mode,
  };
}

function parseBindToMount(bind: string): DockerMount {
  const parsed = parseBindSpec(bind);
  const modeParts = (parsed.mode ?? '').split(',').filter((part) => part.length > 0);
  const readOnly = modeParts.includes('ro');
  return {
    type: 'bind',
    source: parsed.source,
    destination: parsed.destination,
    read_write: !readOnly,
    read_only: readOnly,
    mode: parsed.mode,
  };
}

export function auditContainerSecurity(
  inspections: Array<{ inspection: ContainerInspection }>
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  for (const { inspection } of inspections) {
    const ctx = { containerId: inspection.id, containerName: inspection.name };
    const host = inspection.host_config;

    if (host?.privileged) {
      findings.push(
        finding(
          ctx,
          'privileged-container',
          'critical',
          'HostConfig.Privileged=true',
          'Privileged containers have broad host capabilities and may expose the host to container escape risk.',
          'Remove privileged mode and grant only the specific capabilities required.'
        )
      );
    }
    if (host?.pid_mode === 'host') {
      findings.push(
        finding(
          ctx,
          'host-pid-namespace',
          'high',
          'HostConfig.PidMode=host',
          'The container shares the host PID namespace.',
          'Remove host PID namespace sharing unless host process visibility is explicitly required.'
        )
      );
    }
    if (host?.ipc_mode === 'host') {
      findings.push(
        finding(
          ctx,
          'host-ipc-namespace',
          'high',
          'HostConfig.IpcMode=host',
          'The container shares the host IPC namespace.',
          'Remove host IPC namespace sharing unless explicitly required.'
        )
      );
    }
    if (host?.network_mode === 'host') {
      findings.push(
        finding(
          ctx,
          'host-network-namespace',
          'high',
          'HostConfig.NetworkMode=host',
          'The container shares the host network namespace.',
          'Use a dedicated Docker network and publish only required ports.'
        )
      );
    }
    if (
      host?.pid_mode &&
      host.pid_mode !== 'private' &&
      host.pid_mode !== 'host' &&
      host.pid_mode.startsWith('container:')
    ) {
      findings.push(
        finding(
          ctx,
          'shared-pid-namespace',
          'high',
          `HostConfig.PidMode=${host.pid_mode}`,
          'The container joins another container PID namespace.',
          'Remove container namespace joins unless process-level isolation is explicitly required.'
        )
      );
    }

    const useMounts = Array.isArray(inspection.mounts) && inspection.mounts.length > 0;
    const fromBinds = !useMounts;
    const mounts: DockerMount[] = useMounts
      ? (inspection.mounts ?? [])
      : Array.isArray(host?.binds)
        ? host.binds.map(parseBindToMount)
        : [];

    const sensitiveMounts = mounts.flatMap((mount) => {
      if (mount.type === 'tmpfs') return [];
      if (mount.type === 'volume' || mount.type === 'image') {
        if (isSensitivePath(mount.destination)) return [mount];
        return looksLikeHostPath(mount.source) && isSensitivePath(mount.source) ? [mount] : [];
      }
      if (isSensitivePath(mount.source) || isSensitivePath(mount.destination)) return [mount];
      // A symlinked host path can point at a sensitive directory while the
      // lexical source looks harmless; resolve it when it exists on the host.
      const resolved =
        mount.type === 'bind' ? resolveExistingHostPath(mountSource(mount)) : undefined;
      if (resolved && resolved !== mount.source && isSensitivePath(resolved)) {
        return [{ ...mount, source: resolved }];
      }
      return [];
    });

    if (sensitiveMounts.length > 0) {
      const anyWritable = sensitiveMounts.some(isWritableMount);
      const sev = anyWritable ? 'high' : 'medium';
      findings.push(
        finding(
          ctx,
          'sensitive-host-mount',
          sev,
          `${fromBinds ? 'HostConfig.Binds fallback' : 'Normalized mounts'} include sensitive mounts: ${sensitiveMounts
            .map(
              (mount) => `${mountDescription(mount)}${isWritableMount(mount) ? '' : ' (read-only)'}`
            )
            .join(', ')}`,
          'A mount exposes host-sensitive paths or devices to the container.',
          'Remove broad host mounts; use read-only, least-privilege mounts for only the required files.'
        )
      );
    }

    if (
      host?.ipc_mode &&
      host.ipc_mode !== 'private' &&
      (host.ipc_mode === 'host' || host.ipc_mode.startsWith('container:'))
    ) {
      findings.push(
        finding(
          ctx,
          'shared-ipc-namespace',
          'high',
          `HostConfig.IpcMode=${host.ipc_mode}`,
          'The container shares host or another container IPC namespace.',
          'Use private IPC isolation unless cross-container communication is explicitly required.'
        )
      );
    }
    if (
      host?.network_mode &&
      host.network_mode !== 'default' &&
      host.network_mode.startsWith('container:')
    ) {
      findings.push(
        finding(
          ctx,
          'shared-network-namespace',
          'high',
          `HostConfig.NetworkMode=${host.network_mode}`,
          'The container joins another container network namespace.',
          'Use an explicit Docker network rather than container network namespace sharing.'
        )
      );
    }
    if (host?.cap_add?.length) {
      findings.push(
        finding(
          ctx,
          'added-linux-capabilities',
          'high',
          `HostConfig.CapAdd=${host.cap_add.join(',')}`,
          'The container has Linux capabilities beyond the default set.',
          'Remove unnecessary capabilities and prefer the least-privilege capability set.'
        )
      );
    }
    if (host?.devices && host.devices.length > 0) {
      findings.push(
        finding(
          ctx,
          'host-device-access',
          'high',
          `HostConfig.Devices=${host.devices.length} device mapping(s)`,
          'The container has direct access to host character or block devices.',
          'Remove device mappings unless hardware access is essential; restrict to the minimum specific device.'
        )
      );
    }
    const securityOpt = host?.security_opt?.map((value) => value.toLowerCase()) ?? [];
    const seccomp = securityOpt.find((value) => value.startsWith('seccomp='));
    if (seccomp === 'seccomp=unconfined') {
      findings.push(
        finding(
          ctx,
          'seccomp-unconfined',
          'critical',
          'HostConfig.SecurityOpt=seccomp=unconfined',
          'The container has no seccomp syscall filtering.',
          'Use the default or a constrained seccomp profile.'
        )
      );
    }
    const apparmor = securityOpt.find((value) => value.startsWith('apparmor='));
    if (apparmor === 'apparmor=unconfined') {
      findings.push(
        finding(
          ctx,
          'apparmor-unconfined',
          'critical',
          'HostConfig.SecurityOpt=apparmor=unconfined',
          'The container is not constrained by an AppArmor profile.',
          'Enable the default AppArmor profile or a workload-specific profile.'
        )
      );
    }
    if (!securityOpt.includes('no-new-privileges=true')) {
      findings.push(
        finding(
          ctx,
          'no-new-privileges-disabled',
          'medium',
          'HostConfig.SecurityOpt does not include no-new-privileges=true',
          'Processes may gain additional privileges through setuid or setgid binaries.',
          'Set no-new-privileges=true unless an explicitly audited workload requires privilege changes.'
        )
      );
    }
    if (!host?.pids_limit || host.pids_limit <= 0) {
      findings.push(
        finding(
          ctx,
          'unlimited-pids',
          'medium',
          'HostConfig.PidsLimit is unset or zero',
          'The container is not bounded against fork bombs or excessive thread creation.',
          'Set PidsLimit to an application-specific safe ceiling.'
        )
      );
    }
    if (host?.uts_mode === 'host') {
      findings.push(
        finding(
          ctx,
          'host-uts-namespace',
          'high',
          'HostConfig.UtsMode=host',
          'The container shares the host UTS namespace.',
          'Use a private UTS namespace unless host hostname access is required.'
        )
      );
    }
    if (host?.cgroupns_mode === 'host') {
      findings.push(
        finding(
          ctx,
          'host-cgroup-namespace',
          'high',
          'HostConfig.CgroupnsMode=host',
          'The container has visibility into the host cgroup namespace.',
          'Use private cgroup namespace isolation.'
        )
      );
    }
    if (host?.userns_mode === 'host') {
      findings.push(
        finding(
          ctx,
          'host-user-namespace',
          'high',
          'HostConfig.UsernsMode=host',
          'The container bypasses user namespace remapping.',
          'Use remapped or rootless user namespaces where supported.'
        )
      );
    }

    // docker socket detection
    const socketMounts = mounts.filter(
      (mount) => isSocketPath(mount.source) || isSocketPath(mount.destination)
    );
    if (socketMounts.length > 0) {
      const evidenceParts = socketMounts.map((mount) => {
        const type = mount.type ?? 'bind';
        const source = mountSource(mount);
        const destination = mount.destination;
        const writable = isWritableMount(mount);
        const name =
          mount.name && mount.source !== '' && mount.name !== mount.source
            ? ` (name=${mount.name})`
            : '';
        const where = fromBinds ? 'HostConfig.Binds' : 'Mount';
        return `${where} (type=${type}) ${source} -> ${destination}${name}${
          writable ? ' (writable)' : ' (read-only)'
        }`;
      });
      findings.push(
        finding(
          ctx,
          'docker-socket-mount',
          'critical',
          evidenceParts.join('; '),
          'A mounted Docker socket grants effective Docker daemon control, including host-impacting operations.',
          'Remove the Docker socket mount. Use a purpose-built read-only proxy or authorization plugin if daemon access is unavoidable.'
        )
      );
    }

    if (!host?.memory || host.memory <= 0) {
      findings.push(
        finding(
          ctx,
          'missing-memory-limit',
          'medium',
          'HostConfig.Memory is unset or zero',
          'The container can consume unbounded memory relative to its host or cgroup.',
          'Set a memory limit and reserve/swap policy appropriate for the workload.'
        )
      );
    }
    if (!host?.cpu_quota || host.cpu_quota <= 0) {
      findings.push(
        finding(
          ctx,
          'missing-cpu-limit',
          'low',
          'HostConfig.CpuQuota is unset or zero',
          'The container is not constrained by a CPU quota.',
          'Set CPU quota or shares if workload isolation is required.'
        )
      );
    }
    if (!host?.readonly_rootfs) {
      findings.push(
        finding(
          ctx,
          'writable-root-filesystem',
          'medium',
          'HostConfig.ReadonlyRootfs is false or unset',
          'The container filesystem can be modified at runtime.',
          'Enable a read-only root filesystem and mount only required writable volumes.'
        )
      );
    }
    if (!inspection.config?.healthcheck) {
      findings.push(
        finding(
          ctx,
          'missing-healthcheck',
          'low',
          'Container config has no healthcheck',
          'The runtime may not detect an application-level unhealthy state.',
          'Add a bounded health check that verifies actual application readiness.'
        )
      );
    }
    const user = inspection.config?.user?.trim();
    if (!user || user === 'root' || user === '0' || user.startsWith('0:')) {
      findings.push(
        finding(
          ctx,
          'root-or-unspecified-user',
          'medium',
          `Config.User=${user || '(unset)'}`,
          'The container process runs as root or its effective user is unspecified.',
          'Configure a dedicated non-root user and verify application file permissions.'
        )
      );
    }
    const portBindings = inspection.network_settings?.ports
      ? Object.values(inspection.network_settings.ports).flatMap((value) =>
          Array.isArray(value) ? value : []
        )
      : [];
    const wildcardPorts = portBindings.filter((binding) => {
      if (typeof binding !== 'object' || binding === null) return false;
      const hostIp = (binding as Record<string, unknown>).HostIp;
      return hostIp === undefined || hostIp === '' || hostIp === '0.0.0.0' || hostIp === '::';
    }).length;
    const loopbackPorts = portBindings.filter((binding) => {
      if (typeof binding !== 'object' || binding === null) return false;
      const hostIp = (binding as Record<string, unknown>).HostIp;
      return hostIp === '127.0.0.1' || hostIp === '::1';
    }).length;
    if (wildcardPorts > 0) {
      findings.push(
        finding(
          ctx,
          'wildcard-published-ports',
          'medium',
          `${wildcardPorts} wildcard port binding(s) expose host listeners`,
          'Wildcard published ports expand the container application attack surface on host interfaces.',
          'Restrict published addresses and ports, or use an internal Docker network and reverse proxy.'
        )
      );
    }
    if (loopbackPorts > 0 && wildcardPorts === 0) {
      findings.push(
        finding(
          ctx,
          'loopback-published-ports',
          'low',
          `${loopbackPorts} loopback-only port binding(s) are published`,
          'Loopback-only bindings reduce exposure but still allow host-local access.',
          'Prefer no published port where possible or use a local reverse proxy.'
        )
      );
    }
  }

  return findings;
}
