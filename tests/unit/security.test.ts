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
});
