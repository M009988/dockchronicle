import { mkdirSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { auditContainerSecurity } from '../../src/analysis/security.js';
import type { ContainerInspection, DockerMount } from '../../src/models/index.js';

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

describe('security audit hardening', () => {
  function makeInspection(overrides: Partial<ContainerInspection> = {}): ContainerInspection {
    return {
      id: 'hardening-1',
      name: 'hardening',
      image: 'hardening:latest',
      state: { status: 'running', running: true, paused: false, restarting: false },
      host_config: {
        memory: 100,
        cpu_quota: 10000,
        readonly_rootfs: true,
        pids_limit: 100,
      },
      config: { user: '10001', healthcheck: { test: ['CMD', 'true'] } },
      network_settings: { ports: {} },
      ...overrides,
    } as ContainerInspection;
  }

  const rules = (findings: Array<{ rule: string }>) => findings.map((f) => f.rule);
  const containsRule = (findings: Array<{ rule: string }>, rule: string) =>
    rules(findings).includes(rule);

  it('detects nested sensitive bind mounts', () => {
    for (const source of [
      '/etc/ssl/private',
      '/root/.ssh',
      '/home/user/.ssh',
      '/var/run/docker.sock.d',
      '/var/lib/docker/volumes/x/_data',
      '/proc/1/root/etc',
    ]) {
      const inspection = makeInspection({
        mounts: [
          {
            type: 'bind',
            source,
            destination: source,
            read_write: true,
            read_only: false,
          } as DockerMount,
        ],
      });
      expect(containsRule(auditContainerSecurity([{ inspection }]), 'sensitive-host-mount')).toBe(
        true
      );
    }
  });

  it('does not flag boundary siblings of sensitive paths', () => {
    for (const source of [
      '/etcetera',
      '/homework',
      '/var/rund',
      '/runnable',
      '/tmp/myetc',
      '/usr/local/bin',
    ]) {
      const inspection = makeInspection({
        mounts: [
          {
            type: 'bind',
            source,
            destination: '/data',
            read_write: true,
            read_only: false,
          } as DockerMount,
        ],
      });
      expect(containsRule(auditContainerSecurity([{ inspection }]), 'sensitive-host-mount')).toBe(
        false
      );
    }
  });

  it('flags traversal that resolves to sensitive paths but not benign traversal', () => {
    for (const source of [
      '/tmp/../etc/passwd',
      '/etc/./passwd',
      '//etc//passwd',
      '/etc/passwd/..',
    ]) {
      const inspection = makeInspection({
        mounts: [
          {
            type: 'bind',
            source,
            destination: '/data',
            read_write: true,
            read_only: false,
          } as DockerMount,
        ],
      });
      expect(containsRule(auditContainerSecurity([{ inspection }]), 'sensitive-host-mount')).toBe(
        true
      );
    }
    const benign = makeInspection({
      mounts: [
        {
          type: 'bind',
          source: '/tmp/a/../b',
          destination: '/data',
          read_write: true,
          read_only: false,
        } as DockerMount,
      ],
    });
    expect(
      containsRule(auditContainerSecurity([{ inspection: benign }]), 'sensitive-host-mount')
    ).toBe(false);
  });

  it('resolves symlinks in bind sources before the sensitive-path check', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-sec-'));
    const linked = join(directory, 'linked');
    const ordinary = join(directory, 'ordinary');
    mkdirSync(ordinary);
    try {
      symlinkSync('/etc', linked);
      symlinkSync(ordinary, join(directory, 'ordinary-link'));

      const viaSymlink = makeInspection({
        mounts: [
          {
            type: 'bind',
            source: linked,
            destination: '/data',
            read_write: true,
            read_only: false,
          } as DockerMount,
        ],
      });
      const findings = auditContainerSecurity([{ inspection: viaSymlink }]);
      expect(containsRule(findings, 'sensitive-host-mount')).toBe(true);
      expect(findings.find((f) => f.rule === 'sensitive-host-mount')?.evidence).toContain('/etc');

      const ordinaryInspection = makeInspection({
        mounts: [
          {
            type: 'bind',
            source: join(directory, 'ordinary-link'),
            destination: '/data',
            read_write: true,
            read_only: false,
          } as DockerMount,
        ],
      });
      expect(
        containsRule(
          auditContainerSecurity([{ inspection: ordinaryInspection }]),
          'sensitive-host-mount'
        )
      ).toBe(false);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('handles Windows drive, UNC, verbatim, and drive-relative sensitive paths', () => {
    const cases = [
      ['C:\\Windows\\System32', 'C:\\Windows'],
      ['C:\\etc\\passwd', 'C:\\data'],
      ['C:\\Program Files\\App', 'C:\\data'],
      [String.raw`\\?\C:\var\run\docker.sock`, 'C:\\data'],
      ['C:\\data', 'C:\\data'],
    ];
    for (const [source, destination] of cases) {
      const inspection = makeInspection({
        mounts: [
          {
            type: 'bind',
            source,
            destination,
            read_write: true,
            read_only: false,
          } as DockerMount,
        ],
      });
      const findings = auditContainerSecurity([{ inspection }]);
      if (source === 'C:\\data') {
        expect(containsRule(findings, 'sensitive-host-mount')).toBe(false);
        expect(containsRule(findings, 'docker-socket-mount')).toBe(false);
      } else {
        expect(containsRule(findings, 'sensitive-host-mount')).toBe(true);
      }
    }
  });

  it('flags a sensitive destination drive on Windows', () => {
    const inspection = makeInspection({
      mounts: [
        {
          type: 'bind',
          source: 'C:\\data',
          destination: 'C:\\etc',
          read_write: true,
          read_only: false,
        } as DockerMount,
      ],
    });
    expect(containsRule(auditContainerSecurity([{ inspection }]), 'sensitive-host-mount')).toBe(
      true
    );
  });

  it('uses mounts when non-empty and falls back to binds when mounts is empty', () => {
    const withMounts = makeInspection({
      mounts: [
        {
          type: 'bind',
          source: '/etc/ssl/private',
          destination: '/etc/ssl/private',
          read_write: true,
          read_only: false,
        } as DockerMount,
      ],
      host_config: {
        ...makeInspection().host_config,
        binds: ['/var/run/docker.sock:/var/run/docker.sock'],
      },
    });
    expect(
      containsRule(auditContainerSecurity([{ inspection: withMounts }]), 'sensitive-host-mount')
    ).toBe(true);

    const fallback = makeInspection({
      mounts: [] as DockerMount[],
      host_config: {
        ...makeInspection().host_config,
        binds: ['/etc/passwd:/data'],
      },
    });
    const findings = auditContainerSecurity([{ inspection: fallback }]);
    expect(containsRule(findings, 'sensitive-host-mount')).toBe(true);
    expect(findings.find((f) => f.rule === 'sensitive-host-mount')?.evidence).toContain(
      'HostConfig.Binds'
    );
  });

  it('detects named volumes mounted at sensitive destinations', () => {
    const inspection = makeInspection({
      mounts: [
        {
          type: 'volume',
          source: 'my-secret-volume',
          name: 'my-secret-volume',
          destination: '/etc',
          read_write: true,
          read_only: false,
        } as DockerMount,
      ],
    });
    const findings = auditContainerSecurity([{ inspection }]);
    expect(containsRule(findings, 'sensitive-host-mount')).toBe(true);
    expect(findings.find((f) => f.rule === 'sensitive-host-mount')?.evidence).toContain('volume');
    expect(findings.find((f) => f.rule === 'sensitive-host-mount')?.evidence).toContain(
      'my-secret-volume'
    );
  });

  it('does not flag tmpfs at /tmp', () => {
    const inspection = makeInspection({
      mounts: [
        {
          type: 'tmpfs',
          source: '',
          destination: '/tmp',
          read_write: true,
          read_only: false,
        } as DockerMount,
      ],
    });
    expect(containsRule(auditContainerSecurity([{ inspection }]), 'sensitive-host-mount')).toBe(
      false
    );
  });

  it('handles npipe and cluster mounts without crashing and flags sockets', () => {
    for (const type of ['npipe', 'cluster', 'image']) {
      const inspection = makeInspection({
        mounts: [
          {
            type,
            source: '/run/podman/podman.sock',
            destination: '/var/run/podman.sock',
            read_write: false,
            read_only: true,
          } as DockerMount,
        ],
      });
      const findings = auditContainerSecurity([{ inspection }]);
      expect(containsRule(findings, 'docker-socket-mount')).toBe(true);
    }
  });

  it('detects runtime sockets as source or destination, bind and volume, writable and read-only', () => {
    const sockets = [
      '/var/run/docker.sock',
      '/run/docker.sock',
      '/run/containerd/containerd.sock',
      '/run/podman/podman.sock',
      '/run/crio/crio.sock',
    ];
    for (const socket of sockets) {
      for (const type of ['bind', 'volume'] as const) {
        for (const writable of [true, false]) {
          const inspection = makeInspection({
            mounts: [
              {
                type,
                source: socket,
                destination: socket === '/var/run/docker.sock' ? '/tmp/docker.sock' : '/data',
                read_write: writable,
                read_only: !writable,
              } as DockerMount,
            ],
          });
          const findings = auditContainerSecurity([{ inspection }]);
          expect(containsRule(findings, 'docker-socket-mount')).toBe(true);
        }
      }
    }
  });

  it('uses accurate evidence for normalized mounts and binds fallback', () => {
    const normalized = makeInspection({
      mounts: [
        {
          type: 'bind',
          source: '/run/containerd/containerd.sock',
          destination: '/data/containerd.sock',
          read_write: true,
          read_only: false,
        } as DockerMount,
      ],
      host_config: { ...makeInspection().host_config, binds: undefined },
    });
    const normFindings = auditContainerSecurity([{ inspection: normalized }]);
    const socketFinding = normFindings.find((f) => f.rule === 'docker-socket-mount');
    expect(socketFinding?.evidence).toContain('type=bind');
    expect(socketFinding?.evidence).toContain('/run/containerd/containerd.sock');
    expect(socketFinding?.evidence).not.toContain('HostConfig.Binds includes /var/run/docker.sock');

    const fallback = makeInspection({
      mounts: [] as DockerMount[],
      host_config: {
        ...makeInspection().host_config,
        binds: ['/run/podman/podman.sock:/data/podman.sock:rw'],
      },
    });
    const fallbackFindings = auditContainerSecurity([{ inspection: fallback }]);
    const socketFallback = fallbackFindings.find((f) => f.rule === 'docker-socket-mount');
    expect(socketFallback?.evidence).toContain('HostConfig.Binds');
    expect(socketFallback?.evidence).toContain('/run/podman/podman.sock');
  });

  it('reports read-only sensitive mounts but not ordinary writable data mounts', () => {
    const readOnlySensitive = makeInspection({
      mounts: [
        {
          type: 'bind',
          source: '/etc/passwd',
          destination: '/etc/passwd',
          read_write: false,
          read_only: true,
        } as DockerMount,
      ],
    });
    const roFindings = auditContainerSecurity([{ inspection: readOnlySensitive }]);
    expect(containsRule(roFindings, 'sensitive-host-mount')).toBe(true);
    expect(roFindings.find((f) => f.rule === 'sensitive-host-mount')?.severity).toBe('medium');

    const ordinary = makeInspection({
      mounts: [
        {
          type: 'bind',
          source: '/data',
          destination: '/data',
          read_write: true,
          read_only: false,
        } as DockerMount,
      ],
    });
    expect(
      containsRule(auditContainerSecurity([{ inspection: ordinary }]), 'sensitive-host-mount')
    ).toBe(false);
  });
});

describe('security audit adversarial completeness', () => {
  type Finding = ReturnType<typeof auditContainerSecurity>[number];

  const defaultHostConfig: NonNullable<ContainerInspection['host_config']> = {
    memory: 100,
    cpu_quota: 10000,
    readonly_rootfs: true,
    pids_limit: 100,
  };

  function makeInspection(overrides: Partial<ContainerInspection> = {}): ContainerInspection {
    return {
      id: 'adversarial-1',
      name: 'adversarial',
      image: 'adversarial:latest',
      state: { status: 'running', running: true, paused: false, restarting: false },
      host_config: { ...defaultHostConfig },
      config: { user: '10001', healthcheck: { test: ['CMD', 'true'] } },
      network_settings: { ports: {} },
      ...overrides,
    } as ContainerInspection;
  }

  function mount(
    type: DockerMount['type'],
    source: string,
    destination: string,
    options: { readOnly?: boolean; name?: string } = {}
  ): DockerMount {
    return {
      type,
      source,
      destination,
      read_write: options.readOnly !== true,
      read_only: options.readOnly === true,
      name: options.name,
    };
  }

  const ruleNames = (findings: Finding[]) => findings.map((finding) => finding.rule);
  const hasRule = (findings: Finding[], rule: string) => ruleNames(findings).includes(rule);
  const findingFor = (findings: Finding[], rule: string) => findings.find((f) => f.rule === rule);

  it('flags POSIX double-slash paths but not ordinary UNC data shares', () => {
    for (const source of ['//etc/passwd', '//etc//passwd', '//etc//ssl//private']) {
      const inspection = makeInspection({ mounts: [mount('bind', source, '/data')] });
      expect(hasRule(auditContainerSecurity([{ inspection }]), 'sensitive-host-mount')).toBe(true);
    }
    for (const source of ['//server/share/data', '//server/share/tmp']) {
      const inspection = makeInspection({ mounts: [mount('bind', source, '/data')] });
      expect(hasRule(auditContainerSecurity([{ inspection }]), 'sensitive-host-mount')).toBe(false);
    }
  });

  it('flags UNC and verbatim UNC system paths but not ordinary data under a share', () => {
    for (const source of [
      String.raw`\\server\share\Windows\System32`,
      String.raw`\\server\share\Program Files\App`,
      String.raw`\\server\share\Users\alice`,
      String.raw`\\?\UNC\server\share\Windows\System32`,
    ]) {
      const inspection = makeInspection({ mounts: [mount('bind', source, 'C:\\data')] });
      expect(hasRule(auditContainerSecurity([{ inspection }]), 'sensitive-host-mount')).toBe(true);
    }
    for (const source of [String.raw`\\server\share\data`, String.raw`\\?\UNC\server\share\data`]) {
      const inspection = makeInspection({ mounts: [mount('bind', source, 'C:\\data')] });
      expect(hasRule(auditContainerSecurity([{ inspection }]), 'sensitive-host-mount')).toBe(false);
    }
  });

  it('flags the Windows drive root but not ordinary subdirectories', () => {
    const root = makeInspection({ mounts: [mount('bind', 'C:\\', 'C:\\data')] });
    expect(hasRule(auditContainerSecurity([{ inspection: root }]), 'sensitive-host-mount')).toBe(
      true
    );
    const ordinary = makeInspection({ mounts: [mount('bind', 'C:\\data', 'C:\\data')] });
    expect(
      hasRule(auditContainerSecurity([{ inspection: ordinary }]), 'sensitive-host-mount')
    ).toBe(false);
  });

  it('is case-sensitive on POSIX and case-insensitive on Windows', () => {
    const posixUpper = makeInspection({ mounts: [mount('bind', '/ETC/passwd', '/data')] });
    expect(
      hasRule(auditContainerSecurity([{ inspection: posixUpper }]), 'sensitive-host-mount')
    ).toBe(false);
    const windowsUpper = makeInspection({
      mounts: [mount('bind', 'C:\\WINDOWS\\System32', 'C:\\data')],
    });
    expect(
      hasRule(auditContainerSecurity([{ inspection: windowsUpper }]), 'sensitive-host-mount')
    ).toBe(true);
  });

  it('does not flag tmpfs mounts as host-sensitive paths but still detects socket paths', () => {
    for (const destination of ['/etc', '/root/.ssh', '/var/run/docker.sock']) {
      const inspection = makeInspection({ mounts: [mount('tmpfs', '', destination)] });
      const findings = auditContainerSecurity([{ inspection }]);
      expect(hasRule(findings, 'sensitive-host-mount')).toBe(false);
      expect(hasRule(findings, 'docker-socket-mount')).toBe(destination === '/var/run/docker.sock');
    }
  });

  it('flags nested sensitive paths but not socket-like siblings', () => {
    for (const source of [
      '/var/run/docker.sock.d',
      '/proc/1/root/etc',
      '/var/lib/docker/volumes/x/_data',
      '/etc/ssl/private',
      '/root/.ssh',
      '/home/user/.ssh',
    ]) {
      const inspection = makeInspection({ mounts: [mount('bind', source, source)] });
      const findings = auditContainerSecurity([{ inspection }]);
      expect(hasRule(findings, 'sensitive-host-mount')).toBe(true);
      expect(hasRule(findings, 'docker-socket-mount')).toBe(false);
    }
  });

  it('flags writable sensitive mounts as high and read-only as medium, including binds fallback', () => {
    const writable = makeInspection({
      mounts: [mount('bind', '/etc/ssl/private', '/etc/ssl/private')],
    });
    expect(
      findingFor(auditContainerSecurity([{ inspection: writable }]), 'sensitive-host-mount')
        ?.severity
    ).toBe('high');

    const readOnly = makeInspection({
      mounts: [mount('bind', '/root/.ssh', '/root/.ssh', { readOnly: true })],
    });
    expect(
      findingFor(auditContainerSecurity([{ inspection: readOnly }]), 'sensitive-host-mount')
        ?.severity
    ).toBe('medium');

    const fallbackReadOnly = makeInspection({
      mounts: [] as DockerMount[],
      host_config: { ...defaultHostConfig, binds: ['/etc/passwd:/data:ro'] },
    });
    const fallbackFindings = auditContainerSecurity([{ inspection: fallbackReadOnly }]);
    expect(hasRule(fallbackFindings, 'sensitive-host-mount')).toBe(true);
    expect(findingFor(fallbackFindings, 'sensitive-host-mount')?.severity).toBe('medium');
    expect(findingFor(fallbackFindings, 'sensitive-host-mount')?.evidence).toContain(
      'HostConfig.Binds'
    );
  });

  it('flags sockets as source or destination across mount types and modes with accurate evidence', () => {
    const sockets = [
      '/var/run/docker.sock',
      '/run/docker.sock',
      '/run/containerd/containerd.sock',
      '/run/podman/podman.sock',
      '/run/crio/crio.sock',
    ];
    for (const socket of sockets) {
      for (const writable of [true, false]) {
        const cases: Array<{ type: DockerMount['type']; source: string; destination: string }> = [
          { type: 'bind', source: socket, destination: '/data' },
          { type: 'bind', source: '/data', destination: socket },
          { type: 'volume', source: 'socket-volume', destination: socket },
          { type: 'volume', source: socket, destination: '/data' },
        ];
        for (const spec of cases) {
          const inspection = makeInspection({
            mounts: [mount(spec.type, spec.source, spec.destination, { readOnly: !writable })],
          });
          const findings = auditContainerSecurity([{ inspection }]);
          expect(hasRule(findings, 'docker-socket-mount')).toBe(true);
          const evidence = findingFor(findings, 'docker-socket-mount')?.evidence ?? '';
          expect(evidence).toContain(`type=${spec.type}`);
          expect(evidence).toContain(socket);
          expect(evidence).toContain(spec.destination);
          if (!writable) expect(evidence).toContain('read-only');
          else expect(evidence).toContain('writable');
        }
      }
    }
  });

  it('reports volume socket mounts with type, volume name, and no stale binds claim', () => {
    const inspection = makeInspection({
      mounts: [mount('volume', 'docker-sock-volume', '/var/run/docker.sock', { readOnly: true })],
    });
    const findings = auditContainerSecurity([{ inspection }]);
    const evidence = findingFor(findings, 'docker-socket-mount')?.evidence ?? '';
    expect(evidence).toContain('type=volume');
    expect(evidence).toContain('docker-sock-volume');
    expect(evidence).toContain('/var/run/docker.sock');
    expect(evidence).toContain('read-only');
    expect(evidence).not.toContain('HostConfig.Binds includes');
  });

  it('uses accurate evidence for normalized mounts and the binds fallback', () => {
    const normalized = makeInspection({
      mounts: [mount('bind', '/run/podman/podman.sock', '/data/podman.sock')],
      host_config: { ...defaultHostConfig, binds: ['/etc/passwd:/data'] },
    });
    const normalizedFindings = auditContainerSecurity([{ inspection: normalized }]);
    const normalizedEvidence =
      findingFor(normalizedFindings, 'docker-socket-mount')?.evidence ?? '';
    expect(normalizedEvidence).toContain('type=bind');
    expect(normalizedEvidence).toContain('/run/podman/podman.sock');
    expect(normalizedEvidence).toContain('/data/podman.sock');
    expect(normalizedEvidence).not.toContain('HostConfig.Binds');

    const sensitiveNormalized = makeInspection({
      mounts: [mount('bind', '/etc/ssl/private', '/etc/ssl/private')],
    });
    const sensitiveEvidence =
      findingFor(
        auditContainerSecurity([{ inspection: sensitiveNormalized }]),
        'sensitive-host-mount'
      )?.evidence ?? '';
    expect(sensitiveEvidence).toContain('Normalized mounts');
    expect(sensitiveEvidence).toContain('bind');
    expect(sensitiveEvidence).toContain('/etc/ssl/private');
    expect(sensitiveEvidence).not.toContain('HostConfig.Binds');

    const fallback = makeInspection({
      mounts: [] as DockerMount[],
      host_config: {
        ...defaultHostConfig,
        binds: ['/run/podman/podman.sock:/data/podman.sock:rw'],
      },
    });
    const fallbackFindings = auditContainerSecurity([{ inspection: fallback }]);
    const fallbackEvidence = findingFor(fallbackFindings, 'docker-socket-mount')?.evidence ?? '';
    expect(fallbackEvidence).toContain('HostConfig.Binds');
    expect(fallbackEvidence).toContain('/run/podman/podman.sock');
  });

  it('prefers non-empty mounts over binds without merging', () => {
    const inspection = makeInspection({
      mounts: [mount('bind', '/data', '/data')],
      host_config: { ...defaultHostConfig, binds: ['/etc/passwd:/data'] },
    });
    const findings = auditContainerSecurity([{ inspection }]);
    expect(hasRule(findings, 'sensitive-host-mount')).toBe(false);
    expect(hasRule(findings, 'docker-socket-mount')).toBe(false);
  });

  it('flags traversal into sensitive paths but not benign traversal', () => {
    for (const source of [
      '/tmp/../etc/passwd',
      '/etc/./passwd',
      '//etc//passwd',
      '//etc/passwd',
      '/etc/passwd/..',
      '/tmp/../../etc/passwd',
    ]) {
      const inspection = makeInspection({ mounts: [mount('bind', source, '/data')] });
      expect(hasRule(auditContainerSecurity([{ inspection }]), 'sensitive-host-mount')).toBe(true);
    }
    for (const source of ['/tmp/a/../b', '/var/rund/../runnable', '/usr/local/bin/../share']) {
      const inspection = makeInspection({ mounts: [mount('bind', source, '/data')] });
      expect(hasRule(auditContainerSecurity([{ inspection }]), 'sensitive-host-mount')).toBe(false);
    }
  });

  it('parses Windows bind specs with drive letters, UNC, and modes in the fallback', () => {
    const cases: Array<[string, boolean, 'high' | 'medium' | undefined]> = [
      ['C:\\data:C:\\etc', true, 'high'],
      ['C:\\data:C:\\etc:ro', true, 'medium'],
      ['C:\\data:C:\\Windows\\System32', true, 'high'],
      ['\\\\server\\share:/data:rw', true, 'high'],
      ['/host:/data:ro', false, undefined],
      ['/etc/passwd:/data:ro', true, 'medium'],
    ];
    for (const [bind, expectedSensitive, expectedSeverity] of cases) {
      const inspection = makeInspection({
        mounts: [] as DockerMount[],
        host_config: { ...defaultHostConfig, binds: [bind] },
      });
      const findings = auditContainerSecurity([{ inspection }]);
      expect(hasRule(findings, 'sensitive-host-mount')).toBe(expectedSensitive);
      if (expectedSensitive) {
        expect(findingFor(findings, 'sensitive-host-mount')?.severity).toBe(expectedSeverity);
      }
    }
  });
});
