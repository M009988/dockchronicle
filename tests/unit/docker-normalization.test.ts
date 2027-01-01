import { describe, expect, it } from 'vitest';
import {
  demuxDockerLogBuffer,
  normalizeContainerInfo,
  normalizeContainerInspect,
  normalizeResourceSample,
  normalizeDockerEvent,
} from '../../src/docker/dockerode.js';

describe('Docker normalization', () => {
  it('demultiplexes Docker log frames', () => {
    const frame = Buffer.alloc(8);
    frame[0] = 1;
    frame.writeUInt32BE(5, 4);
    const payload = Buffer.from('hello');
    expect(demuxDockerLogBuffer(Buffer.concat([frame, payload]))).toBe('hello');
  });

  it('normalizes container list IDs and timestamps', () => {
    const container = normalizeContainerInfo({
      Id: '1234567890abcdef',
      Names: ['/api'],
      Image: 'api:latest',
      State: 'running',
      Status: 'Up',
      Created: 1_700_000_000,
      Ports: [],
      Mounts: [],
    });
    expect(container.short_id).toBe('1234567890ab');
    expect(container.created).toBe('2023-11-14T22:13:20.000Z');
  });

  it('sums network counters across interfaces', () => {
    const sample = normalizeResourceSample('container-123', {
      read: '2027-01-01T00:00:00.000Z',
      memory_stats: { usage: 100, limit: 200 },
      networks: {
        eth0: { rx_bytes: 10, tx_bytes: 20 },
        eth1: { rx_bytes: 30, tx_bytes: 40 },
      },
    });
    expect(sample.memory_percent).toBe(50);
    expect(sample.network_rx).toBe(40);
    expect(sample.network_tx).toBe(60);
  });

  it('reports working-set memory and additional resource counters', () => {
    const sample = normalizeResourceSample('container-123', {
      read: 'not-a-timestamp',
      memory_stats: {
        usage: 1000,
        limit: 2000,
        stats: { inactive_file: 400 },
      },
      pids_stats: { current: 12 },
      blkio_stats: {
        io_service_bytes_recursive: [
          { op: 'Read', value: 100 },
          { op: 'Write', value: 50 },
        ],
      },
    });
    expect(sample.memory_usage).toBe(600);
    expect(sample.memory_percent).toBe(30);
    expect(sample.pids).toBe(12);
    expect(sample.block_read).toBe(100);
    expect(sample.block_write).toBe(50);
    expect(Number.isFinite(Date.parse(sample.timestamp))).toBe(true);
  });

  it('redacts credential values from labels', () => {
    const inspection = normalizeContainerInspect({
      Id: 'container-123',
      Name: '/api',
      Config: {
        Labels: {
          password: 'supersecret',
          connection: 'password=supersecret',
        },
      },
    });
    expect(inspection.config?.labels?.password).toBe('[REDACTED]');
    expect(inspection.config?.labels?.connection).not.toContain('supersecret');
  });

  it('redacts health-check commands and Docker event attributes', () => {
    const inspection = normalizeContainerInspect({
      Id: 'container-123',
      Name: '/api',
      Config: {
        Healthcheck: {
          Test: ['CMD-SHELL', 'MYSQL_PWD=supersecret mysql -e true'],
        },
      },
    });
    expect(inspection.config?.healthcheck?.test?.join(' ')).not.toContain('supersecret');

    const event = normalizeDockerEvent({
      Type: 'container',
      Action: 'die',
      Attributes: {
        token: 'supersecret',
        message: 'password=supersecret',
      },
      Actor: {
        ID: 'abcdef1234567890',
        Attributes: { api_key: 'supersecret' },
      },
    });
    expect(JSON.stringify(event)).not.toContain('supersecret');
  });
});
