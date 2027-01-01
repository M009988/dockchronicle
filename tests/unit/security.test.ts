import { describe, expect, it } from 'vitest';
import { auditContainerSecurity } from '../../src/analysis/security.js';
import type { ContainerInspection } from '../../src/models/index.js';

describe('runtime security audit', () => {
  it('finds privileged and Docker socket exposure', () => {
    const inspection = {
      id: 'container-123',
      name: 'api',
      image: 'api:latest',
      state: { status: 'running', running: true, paused: false, restarting: false },
      host_config: {
        privileged: true,
        binds: ['/var/run/docker.sock:/var/run/docker.sock'],
        readonly_rootfs: false,
      },
      config: { user: 'root' },
      network_settings: { ports: {} },
    } as ContainerInspection;

    const findings = auditContainerSecurity([{ inspection }]);
    expect(findings.map((finding) => finding.rule)).toContain('privileged-container');
    expect(findings.map((finding) => finding.rule)).toContain('docker-socket-mount');
  });

  it('does not report socket exposure for ordinary binds', () => {
    const inspection = {
      id: 'container-456',
      name: 'worker',
      image: 'worker:latest',
      state: { status: 'running', running: true, paused: false, restarting: false },
      host_config: {
        privileged: false,
        binds: ['/data:/data:rw'],
        memory: 512,
        cpu_quota: 50_000,
        readonly_rootfs: true,
      },
      config: { user: '10001', healthcheck: { test: ['CMD', 'true'] } },
      network_settings: { ports: {} },
    } as ContainerInspection;

    const findings = auditContainerSecurity([{ inspection }]);
    expect(findings.map((finding) => finding.rule)).not.toContain('docker-socket-mount');
  });

  it('detects Docker socket exposure from normalized top-level mounts', () => {
    const inspection = {
      id: 'container-999',
      name: 'mounted',
      image: 'mounted:latest',
      state: { status: 'running', running: true, paused: false, restarting: false },
      mounts: [
        {
          type: 'bind',
          source: '/var/run/docker.sock',
          destination: '/var/run/docker.sock',
          read_write: true,
          read_only: false,
        },
      ],
      host_config: {
        binds: undefined,
        memory: 100,
        cpu_quota: 10000,
        readonly_rootfs: true,
        pids_limit: 100,
      },
      config: { user: '10001', healthcheck: { test: ['CMD', 'true'] } },
      network_settings: { ports: {} },
    } as ContainerInspection;

    const findings = auditContainerSecurity([{ inspection }]);
    expect(findings.map((finding) => finding.rule)).toContain('docker-socket-mount');
  });

  it('finds unconfined security profiles, host namespaces, devices, and unlimited PIDs', () => {
    const inspection = {
      id: 'container-789',
      name: 'dangerous',
      image: 'dangerous:latest',
      state: { status: 'running', running: true, paused: false, restarting: false },
      host_config: {
        pid_mode: 'host',
        uts_mode: 'host',
        cgroupns_mode: 'host',
        userns_mode: 'host',
        devices: [{ PathOnHost: '/dev/mem', PathInContainer: '/dev/mem' }],
        pids_limit: 0,
        security_opt: ['seccomp=unconfined', 'apparmor=unconfined'],
        memory: 100,
        cpu_quota: 10000,
        readonly_rootfs: true,
      },
      config: { user: '10001', healthcheck: { test: ['CMD', 'true'] } },
      network_settings: { ports: {} },
    } as ContainerInspection;
    const rules = auditContainerSecurity([{ inspection }]).map((finding) => finding.rule);
    expect(rules).toContain('host-pid-namespace');
    expect(rules).toContain('seccomp-unconfined');
    expect(rules).toContain('apparmor-unconfined');
    expect(rules).toContain('host-device-access');
    expect(rules).toContain('unlimited-pids');
  });

  it('distinguishes wildcard and loopback published ports', () => {
    const wildcard = {
      id: 'container-wild',
      name: 'wild',
      image: 'wild:latest',
      state: { status: 'running', running: true, paused: false, restarting: false },
      host_config: { memory: 100, cpu_quota: 10000, readonly_rootfs: true, pids_limit: 100 },
      config: { user: '10001', healthcheck: { test: ['CMD', 'true'] } },
      network_settings: { ports: { '8080/tcp': [{ HostIp: '0.0.0.0', HostPort: '8080' }] } },
    } as ContainerInspection;
    const loopback = {
      ...wildcard,
      id: 'container-loop',
      name: 'loop',
      network_settings: { ports: { '8080/tcp': [{ HostIp: '127.0.0.1', HostPort: '8080' }] } },
    } as ContainerInspection;
    expect(
      auditContainerSecurity([{ inspection: wildcard }]).map((finding) => finding.rule)
    ).toContain('wildcard-published-ports');
    expect(
      auditContainerSecurity([{ inspection: loopback }]).map((finding) => finding.rule)
    ).toContain('loopback-published-ports');
  });
});
