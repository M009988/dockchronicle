import { describe, expect, it } from 'vitest';
import { normalizeContainerInspect } from '../../src/docker/dockerode.js';
import {
  isSecretEnvName,
  redactCredentials,
  redactPersonalPath,
  redactSensitivePath,
} from '../../src/util/redaction.js';
import {
  redactContainerId,
  redactContainerSummaryForShare,
  redactDiagnosticBundleForShare,
  redactEndpointForShare,
  redactEventForShare,
  redactInspectionForShare,
  redactIncidentReportForShare,
  redactRecordingStatusForShare,
  redactSecurityFindingsForShare,
  redactSnapshotForShare,
  redactTopologyForShare,
  redactForShare,
} from '../../src/util/privacy.js';

function typed<T>(value: unknown): T {
  return value as T;
}

const FULL_ID = 'a'.repeat(64);
const NETWORK_ID = 'b'.repeat(64);
const OTHER_ID = 'c'.repeat(64);

describe('secret redaction patterns', () => {
  it('redacts common provider tokens and JWTs', () => {
    expect(redactCredentials('ghp_abcdefghijklmnopqrstuvwxyz123456')).not.toContain('ghp_');
    expect(redactCredentials('github_pat_abcdefghijklmnopqrstuvwxyz123456')).not.toContain(
      'github_pat_'
    );
    expect(redactCredentials('glpat-abcdefghijklmnopQRSTuvwx')).not.toContain('glpat-');
    expect(redactCredentials('xoxb-123456789012-123456789012-abcdefghij')).not.toContain('xoxb-');
    const stripeLiveKey = `sk_live_${'x'.repeat(32)}`;
    expect(redactCredentials(stripeLiveKey)).not.toContain('sk_live_');
    expect(redactCredentials('AKIAABCDEFGHIJKLMNOP')).not.toContain('AKIA');
    expect(redactCredentials('AIzaSyABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')).not.toContain('AIza');
    expect(
      redactCredentials('eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop')
    ).not.toContain('eyJ');
  });

  it('redacts private keys, database URLs, and userinfo', () => {
    const pgp = ['-----BEGIN PGP PRIVATE KEY-----', 'abcdef', '-----END PGP PRIVATE KEY-----'].join(
      '\n'
    );
    expect(redactCredentials(pgp)).not.toContain('BEGIN PGP PRIVATE KEY');
    expect(redactCredentials('mysql://app:supersecret@db:3306/app')).not.toContain('supersecret');
    expect(redactCredentials('postgres://app:supersecret@db/app')).not.toContain('supersecret');
    expect(redactCredentials('https://user:supersecret@github.com/org/repo')).toContain(
      'user:[REDACTED]@'
    );
  });

  it('redacts JSON, authorization, and Docker auth values', () => {
    expect(redactCredentials('{"password":"supersecret","api_key":"abc123"}')).not.toContain(
      'supersecret'
    );
    expect(redactCredentials('Authorization: Basic dXNlcjpwYXNz')).toBe(
      'Authorization: [REDACTED]'
    );
    expect(redactCredentials('Proxy-Authorization: Bearer abc123')).toBe(
      'Proxy-Authorization: [REDACTED]'
    );
    expect(
      redactCredentials('DOCKER_AUTH_CONFIG={"auths":{"registry":{"auth":"dXNlcjpwYXNz"}}}')
    ).not.toContain('dXNlcjpwYXNz');
  });

  it('detects secret-like environment names without over-redacting safe names', () => {
    expect(
      [
        'DB_PASSWORD',
        'MY_CREDENTIALS',
        'SSH_PRIVATE_KEY',
        'TLS_KEY',
        'SESSION_ID',
        'COOKIE',
        'AWS_SECRET_ACCESS_KEY',
        'GITHUB_TOKEN',
        'PRIVATE_KEY',
      ].every((name) => isSecretEnvName(name))
    ).toBe(true);
    expect(
      ['PATH', 'COMPOSE_PROJECT', 'MONKEY', 'TLS_CERT', 'KEYBOARD'].some((name) =>
        isSecretEnvName(name)
      )
    ).toBe(false);
  });
});

describe('path redaction', () => {
  it('redacts user directories without destroying the surrounding path', () => {
    expect(redactPersonalPath('/home/alice/projects/app')).toBe('/home/<redacted>/projects/app');
    expect(redactPersonalPath('/Users/bob/Desktop/file')).toBe('/Users/<redacted>/Desktop/file');
    expect(redactPersonalPath('C:\\Users\\alice\\Documents\\file.txt')).toBe(
      'C:\\Users\\<redacted>\\Documents\\file.txt'
    );
    expect(redactPersonalPath('/run/user/1000/docker.sock')).toBe(
      '/run/user/<redacted>/docker.sock'
    );
  });

  it('redacts sensitive path components and basenames', () => {
    expect(redactSensitivePath('/home/alice/.ssh/id_rsa')).toBe(
      '/home/<redacted>/<redacted>/<redacted>'
    );
    expect(redactSensitivePath('/etc/.aws/credentials')).toBe('/etc/<redacted>/<redacted>');
    expect(redactSensitivePath('/home/alice/.docker/config.json')).toBe(
      '/home/<redacted>/<redacted>/config.json'
    );
    expect(redactSensitivePath('/app/.env.local')).toBe('/app/<redacted>');
    expect(redactSensitivePath('/root/.kube/config')).toBe('/root/<redacted>/config');
    expect(redactSensitivePath('/home/alice/.npmrc')).toBe('/home/<redacted>/<redacted>');
  });
});

describe('share-safe inspection and inventory', () => {
  const raw = {
    Id: FULL_ID,
    Name: '/api',
    Config: {
      Labels: {
        password: 'supersecret',
        'com.docker.compose.project.working_dir': '/home/alice/project',
        'com.example.token': 'ghp_abcdefghijklmnopqrstuvwxyz123456',
      },
      Env: ['PATH=/usr/bin', 'DB_PASSWORD=supersecret'],
      Healthcheck: { Test: ['CMD-SHELL', 'MYSQL_PWD=supersecret mysql -e true'] },
    },
    HostConfig: { Binds: ['/home/alice/.ssh:/root/.ssh:rw'] },
    Mounts: [
      {
        Type: 'bind',
        Source: '/home/alice/.ssh',
        Destination: '/root/.ssh',
        RW: true,
        ReadOnly: false,
      },
    ],
    NetworkSettings: {
      Networks: {
        bridge: {
          IPAddress: '172.17.0.2',
          MacAddress: '02:42:ac:11:00:02',
          Gateway: '172.17.0.1',
          EndpointID: 'abcdef1234567890',
          NetworkID: NETWORK_ID,
          Aliases: ['api', 'api.example'],
          Ports: { '80/tcp': [{ HostIp: '0.0.0.0', HostPort: '8080' }] },
        },
      },
      Ports: { '80/tcp': [{ HostIp: '203.0.113.5', HostPort: '8080' }] },
    },
  };

  it('keeps internal metadata but redacts share-safe inspection output', () => {
    const internal = normalizeContainerInspect(raw);
    expect(internal.network_settings?.networks?.bridge).toMatchObject({
      IPAddress: '172.17.0.2',
      MacAddress: '02:42:ac:11:00:02',
      Gateway: '172.17.0.1',
    });
    expect(internal.mounts?.[0]?.source).toBe('/home/alice/.ssh');
    expect(internal.config?.labels?.password).toBe('[REDACTED]');

    const shared = redactInspectionForShare(internal) as typeof internal;
    const serialized = JSON.stringify(shared);
    expect(shared.id).toBe(FULL_ID.slice(0, 12));
    expect(serialized).not.toContain('supersecret');
    expect(serialized).not.toContain('ghp_');
    expect(serialized).not.toContain('/home/alice');
    expect(serialized).not.toContain('.ssh');
    expect(serialized).not.toContain('172.17.0.2');
    expect(serialized).not.toContain('02:42:ac:11:00:02');
    expect(serialized).not.toContain('172.17.0.1');
    expect(serialized).not.toContain('abcdef1234567890');
    expect(serialized).not.toContain(NETWORK_ID);
    expect(serialized).not.toContain('203.0.113.5');
    expect(serialized).toContain('0.0.0.0');
    expect(serialized).toContain('PATH=[REDACTED]');
  });

  it('redacts container summaries, images, mounts, and port IPs', () => {
    const shared = redactContainerSummaryForShare({
      id: FULL_ID,
      short_id: 'aaaaaaaaaaaa',
      names: ['/api'],
      image: 'registry.example.com/user:pass@corp/app:tag',
      ports: [
        { private_port: 80, public_port: 8080, type: 'tcp', ip: '203.0.113.5' },
        { private_port: 22, public_port: 2222, type: 'tcp', ip: '0.0.0.0' },
      ],
      mounts: [{ source: '/home/alice/.ssh', destination: '/root/.ssh', mode: 'rw', rw: true }],
    }) as unknown as Record<string, unknown>;
    const serialized = JSON.stringify(shared);
    expect(shared.id).toBe(FULL_ID.slice(0, 12));
    expect(serialized).not.toContain('pass@');
    expect(serialized).not.toContain('/home/alice');
    expect(serialized).not.toContain('.ssh');
    expect(serialized).toContain('0.0.0.0');
    expect(serialized).not.toContain('203.0.113.5');
  });
});

describe('share-safe topology, findings, status, events, and exports', () => {
  it('redacts topology identifiers, host IPs, paths, and skipped container IDs', () => {
    const topology = {
      nodes: [
        { id: FULL_ID, type: 'container', label: 'aaaaaaaaaaaa' },
        { id: NETWORK_ID, type: 'network', label: 'bridge' },
        { id: 'host:203.0.113.5:8080', type: 'host', label: '203.0.113.5:8080' },
        { id: '/home/alice/.ssh', type: 'volume', label: '/home/alice/.ssh' },
        {
          id: 'registry.example.com/user:pass@corp/app:tag',
          type: 'image',
          label: 'registry.example.com/user:pass@corp/app:tag',
        },
      ],
      edges: [
        { source: FULL_ID, target: NETWORK_ID, relationship: 'r', observed_via: 'docker' },
        {
          source: NETWORK_ID,
          target: 'host:203.0.113.5:8080',
          relationship: 'r',
          observed_via: 'docker',
        },
        { source: FULL_ID, target: '/home/alice/.ssh', relationship: 'r', observed_via: 'docker' },
      ],
      coverage: 'complete',
      containers_scanned: 1,
      containers_skipped: [{ container_id: OTHER_ID, reason: 'failed' }],
    };
    const shared = typed<{
      containers_skipped: Array<{ container_id: string }>;
      edges: Array<{ source: string; target: string }>;
      nodes: Array<{ id: string }>;
    }>(redactTopologyForShare(topology));
    const serialized = JSON.stringify(shared);
    expect(serialized).not.toContain(FULL_ID);
    expect(serialized).not.toContain(NETWORK_ID);
    expect(serialized).not.toContain(OTHER_ID);
    expect(serialized).not.toContain('203.0.113.5');
    expect(serialized).not.toContain('/home/alice');
    expect(serialized).not.toContain('pass@');
    expect(shared.containers_skipped[0].container_id).toBe(OTHER_ID.slice(0, 12));
    expect(shared.edges[0].source).toBe(FULL_ID.slice(0, 12));
    expect(shared.edges[0].target).toBe('<redacted-network-id>');
    expect(shared.nodes[2].id).toBe('host:<redacted-ip>:8080');
  });

  it('redacts finding evidence while retaining the finding', () => {
    const shared = typed<Array<{ rule: string; evidence: string }>>(
      redactSecurityFindingsForShare([
        {
          rule: 'sensitive-host-mount',
          severity: 'high',
          evidence: '/home/alice/.ssh mounted; token=ghp_abcdefghijklmnopqrstuvwxyz123456',
          explanation: 'risk',
          remediation: 'fix',
        },
      ])
    );
    expect(shared).toHaveLength(1);
    expect(shared[0].rule).toBe('sensitive-host-mount');
    expect(shared[0].evidence).not.toContain('alice');
    expect(shared[0].evidence).not.toContain('ghp_');
    expect(shared[0].evidence).toContain('<redacted>');
  });

  it('omits the database path from shareable recording status', () => {
    const shared = redactRecordingStatusForShare({
      enabled: true,
      db_path: '/home/alice/.local/share/dockchronicle/dockchronicle.db',
      event_count: 3,
      snapshot_count: 2,
      gap_count: 1,
      integrity: 'ok',
      db_bytes: 1024,
      total_bytes: 2048,
      max_db_bytes: 4096,
      retention_days: 30,
      storage_limit_enforced: false,
      storage_limit_reason: 'limit',
    }) as unknown as Record<string, unknown>;
    expect(shared).not.toHaveProperty('db_path');
    expect(shared.event_count).toBe(3);
    expect(shared.snapshot_count).toBe(2);
    expect(JSON.stringify(shared)).not.toContain('/home/alice');
  });

  it('redacts event actor identifiers and attributes', () => {
    const shared = typed<{ actor: { id: string } }>(
      redactEventForShare({
        id: 'event-1',
        type: 'container',
        action: 'start',
        actor: { id: FULL_ID, attributes: { password: 'supersecret', path: '/home/alice/.ssh' } },
        attributes: { message: 'password=supersecret' },
        time: '2027-01-01T00:00:00.000Z',
      })
    );
    expect(shared.actor.id).toBe(FULL_ID.slice(0, 12));
    expect(JSON.stringify(shared)).not.toContain('supersecret');
    expect(JSON.stringify(shared)).not.toContain('/home/alice');
  });

  it('redacts snapshots while preserving non-secret environment metadata', () => {
    const snapshot = {
      snapshot_id: 'snapshot-1',
      captured_at: '2027-01-01T00:00:00.000Z',
      payload: {
        environment: { docker_root_dir: '/var/lib/docker', server_version: '29.9.2' },
        containers: [
          {
            id: FULL_ID,
            short_id: 'aaaaaaaaaaaa',
            names: ['/api'],
            image: 'registry.example.com/user:pass@corp/app:tag',
            ports: [{ private_port: 80, public_port: 8080, type: 'tcp', ip: '203.0.113.5' }],
            mounts: [
              { source: '/home/alice/.ssh', destination: '/root/.ssh', mode: 'rw', rw: true },
            ],
          },
        ],
        topology: {
          nodes: [
            { id: FULL_ID, type: 'container', label: 'aaaaaaaaaaaa' },
            { id: NETWORK_ID, type: 'network', label: 'bridge' },
          ],
          edges: [
            { source: FULL_ID, target: NETWORK_ID, relationship: 'r', observed_via: 'docker' },
          ],
          coverage: 'complete',
          containers_scanned: 1,
        },
      },
    };
    const shared = typed<{
      payload: {
        environment: { docker_root_dir: string };
        containers: Array<{ id: string }>;
      };
    }>(redactSnapshotForShare(snapshot));
    const serialized = JSON.stringify(shared);
    expect(shared.payload.environment.docker_root_dir).toBe('/var/lib/docker');
    expect(shared.payload.containers[0].id).toBe(FULL_ID.slice(0, 12));
    expect(serialized).not.toContain('pass@');
    expect(serialized).not.toContain('/home/alice');
    expect(serialized).not.toContain('.ssh');
    expect(serialized).not.toContain(NETWORK_ID);
    expect(serialized).not.toContain('203.0.113.5');
  });

  it('sanitizes diagnostic bundles, events, and snapshots and adds a warning', () => {
    const bundle = {
      exported_at: '2027-01-01T00:00:00.000Z',
      status: {
        enabled: true,
        db_path: '/home/alice/.local/share/dockchronicle/dockchronicle.db',
        event_count: 1,
        snapshot_count: 1,
        gap_count: 0,
        integrity: 'ok',
        db_bytes: 1024,
        total_bytes: 2048,
        max_db_bytes: 4096,
        retention_days: 30,
        storage_limit_enforced: false,
        storage_limit_reason: 'limit',
      },
      events: [
        {
          id: 'event-1',
          type: 'container',
          action: 'start',
          actor: { id: FULL_ID, attributes: { password: 'supersecret' } },
          attributes: { message: '/home/alice/.ssh' },
          time: '2027-01-01T00:00:00.000Z',
        },
      ],
      snapshots: [
        {
          snapshot_id: 'snapshot-1',
          captured_at: '2027-01-01T00:00:00.000Z',
          payload: {
            environment: { docker_root_dir: '/var/lib/docker' },
            containers: [
              {
                id: FULL_ID,
                short_id: 'aaaaaaaaaaaa',
                names: ['/api'],
                image: 'registry.example.com/user:pass@corp/app:tag',
                ports: [],
                mounts: [
                  { source: '/home/alice/.ssh', destination: '/root/.ssh', mode: 'rw', rw: true },
                ],
              },
            ],
            topology: {
              nodes: [{ id: NETWORK_ID, type: 'network', label: 'bridge' }],
              edges: [],
            },
          },
        },
      ],
    };
    const shared = typed<{
      status: Record<string, unknown>;
      events: Array<{ actor: { id: string } }>;
      redaction: { level: string; warning: string };
    }>(redactDiagnosticBundleForShare(bundle));
    const serialized = JSON.stringify(shared);
    expect(shared.status).not.toHaveProperty('db_path');
    expect(shared.events[0].actor.id).toBe(FULL_ID.slice(0, 12));
    expect(serialized).not.toContain('supersecret');
    expect(serialized).not.toContain('/home/alice');
    expect(serialized).not.toContain('.ssh');
    expect(serialized).not.toContain(NETWORK_ID);
    expect(serialized).not.toContain('pass@');
    expect(shared.redaction.level).toBe('share');
    expect(shared.redaction.warning).toContain('may contain sensitive infrastructure metadata');
  });

  it('redacts incident reports, evidence, and event collections', () => {
    const report = {
      container_id: FULL_ID,
      container_name: '/api',
      title: 'Incident investigation: ' + FULL_ID,
      summary: '1 finding(s) detected.',
      generated_at: '2027-01-01T00:00:00.000Z',
      findings: [
        {
          rule: 'docker-socket-mount',
          severity: 'critical',
          evidence: '/home/alice/docker.sock mounted; password=supersecret',
          explanation: 'risk',
          remediation: 'fix',
        },
      ],
      evidence: [
        {
          evidence_id: '11111111-1111-4111-8111-111111111111',
          source: `docker:container:inspect:${FULL_ID}`,
          timestamp: '2027-01-01T00:00:00.000Z',
          payload: { state: 'running', restart_count: 0 },
          object_id: FULL_ID,
        },
      ],
      event_collection: {
        events: [
          {
            id: 'event-1',
            type: 'container',
            action: 'start',
            actor: { id: FULL_ID, attributes: { password: 'supersecret' } },
            attributes: { message: '/home/alice/.ssh' },
            time: '2027-01-01T00:00:00.000Z',
          },
        ],
        complete: true,
        dropped_frames: 0,
        dropped_events: 0,
        max_events: 100,
        accumulated_bytes: 100,
      },
    };
    const shared = typed<{
      container_id: string;
      evidence: Array<{ object_id: string; source: string }>;
    }>(redactIncidentReportForShare(report, FULL_ID));
    const serialized = JSON.stringify(shared);
    expect(shared.container_id).toBe(FULL_ID.slice(0, 12));
    expect(serialized).not.toContain(FULL_ID);
    expect(serialized).not.toContain('supersecret');
    expect(serialized).not.toContain('/home/alice');
    expect(shared.evidence[0].object_id).toBe(FULL_ID.slice(0, 12));
    expect(shared.evidence[0].source).not.toContain(FULL_ID);
  });

  it('redacts endpoint paths and IP hosts', () => {
    const shared = typed<{ socketPath: string; host: string; tls: { ca: string } }>(
      redactEndpointForShare({
        socketPath: '/run/user/1000/docker.sock',
        host: '203.0.113.5',
        port: 2376,
        tls: { ca: '/home/alice/ca.pem' },
      })
    );
    expect(shared.socketPath).toBe('/run/user/<redacted>/docker.sock');
    expect(shared.host).toBe('<redacted-ip>');
    expect(shared.tls.ca).toContain('<redacted>');
  });
});

describe('recursive share redaction', () => {
  it('redacts secret-like keys, credentials, and paths in arbitrary JSON', () => {
    const shared = typed<{
      api_key: string;
      nested: Array<{ password: string; path: string; safe: string }>;
      safe: string;
    }>(
      redactForShare({
        api_key: 'supersecret',
        nested: [{ password: 'abc123', path: '/home/alice/.ssh/id_rsa', safe: 'keep' }],
        safe: 'https://user:supersecret@example.com/repo',
      })
    );
    expect(shared.api_key).toBe('[REDACTED]');
    expect(shared.nested[0].password).toBe('[REDACTED]');
    expect(shared.nested[0].path).toBe('/home/<redacted>/<redacted>/<redacted>');
    expect(shared.nested[0].safe).toBe('keep');
    expect(shared.safe).toContain('user:[REDACTED]@');
  });

  it('shortens full container IDs through the exported helper', () => {
    expect(redactContainerId(FULL_ID)).toBe(FULL_ID.slice(0, 12));
    expect(redactContainerId('short')).toBe('short');
  });
});
