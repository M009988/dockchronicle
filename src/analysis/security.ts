import type { ContainerInspection, SecurityFinding } from '../models/index.js';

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
    const mounts =
      inspection.mounts ??
      (host?.binds ?? []).map((bind) => {
        const parts = bind.split(':');
        const mode = parts.length > 2 ? parts.slice(2).join(',') : undefined;
        return {
          type: 'bind' as const,
          source: parts[0] ?? '',
          destination: parts[1] ?? parts[0] ?? '',
          read_write: !mode?.split(',').includes('ro'),
          read_only: mode?.split(',').includes('ro') ?? false,
          mode,
        };
      });
    const sensitiveMounts = mounts.filter((mount) => {
      const source = mount.source;
      const destination = mount.destination;
      const sensitive =
        source === '/' ||
        ['/proc', '/sys', '/dev', '/etc', '/boot', '/var/run', '/run', '/root', '/home'].includes(
          source
        ) ||
        ['/proc', '/sys', '/dev', '/etc', '/boot', '/var/run', '/run', '/root', '/home'].some(
          (root) => destination?.startsWith(`${root}/`) || destination === root
        );
      return sensitive && !mount.read_only;
    });
    if (sensitiveMounts.length > 0) {
      findings.push(
        finding(
          ctx,
          'sensitive-host-mount',
          'high',
          `Normalized mounts include writable sensitive mounts: ${sensitiveMounts
            .map((mount) => `${mount.source}:${mount.destination}`)
            .join(', ')}`,
          'A bind mount exposes host-sensitive paths or devices to the container.',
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
    if (
      mounts.some((mount) => {
        const runtimeSocket =
          /(^|\/)(docker\.sock|containerd\.sock|podman\.sock|crio\.sock)$/.test(mount.source) ||
          /(^|\/)(docker\.sock|containerd\.sock|podman\.sock|crio\.sock)$/.test(mount.destination);
        return runtimeSocket;
      })
    ) {
      findings.push(
        finding(
          ctx,
          'docker-socket-mount',
          'critical',
          'HostConfig.Binds includes /var/run/docker.sock',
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
