import { describe, expect, it } from 'vitest';
import { collectTopology } from '../../src/collectors/topology.js';
import { createFakeDockerEngine } from '../../src/docker/fake.js';

describe('runtime topology', () => {
  it('reports unavailable coverage when every inspection fails', async () => {
    const engine = createFakeDockerEngine({
      containers: [
        {
          id: 'container-123',
          short_id: 'container-123',
          names: ['/api'],
          image: 'api:latest',
          state: 'running',
          status: 'Up',
          ports: [],
          mounts: [],
        },
      ],
    });
    const topology = await collectTopology(engine, [
      {
        id: 'container-123',
        short_id: 'container-123',
        names: ['/api'],
        image: 'api:latest',
        state: 'running',
        status: 'Up',
        ports: [],
        mounts: [],
      },
    ]);
    expect(topology.coverage).toBe('unavailable');
    expect(topology.containers_scanned).toBe(0);
    expect(topology.containers_skipped?.[0].container_id).toBe('container-123');
  });

  it('uses normalized mounts for topology relationships', async () => {
    const containers = [
      {
        id: 'container-123',
        short_id: 'container-123',
        names: ['/api'],
        image: 'api:latest',
        state: 'running',
        status: 'Up',
        ports: [],
        mounts: [],
      },
    ];
    const engine = createFakeDockerEngine({
      containers,
      inspections: {
        'container-123': {
          id: 'container-123',
          name: 'api',
          image: 'api:latest',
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
        },
      },
    });
    const topology = await collectTopology(engine, containers);
    expect(topology.coverage).toBe('complete');
    expect(topology.edges.some((edge) => edge.relationship === 'container-mounts-bind')).toBe(true);
  });
});
