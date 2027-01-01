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
    if (
      host?.binds?.some((bind) => {
        const source = bind.split(':')[0];
        return /(^|\/)(docker\.sock|containerd\.sock)$/.test(source);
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
    const publishedPorts = inspection.network_settings?.ports
      ? Object.values(inspection.network_settings.ports).filter(
          (value) => Array.isArray(value) && value.length > 0
        ).length
      : 0;
    if (publishedPorts > 0) {
      findings.push(
        finding(
          ctx,
          'published-ports',
          'medium',
          `${publishedPorts} port mapping(s) expose host listeners`,
          'Published ports expand the container application attack surface.',
          'Restrict published addresses and ports, or use an internal Docker network and reverse proxy.'
        )
      );
    }
  }

  return findings;
}
