import { describe, expect, it } from 'vitest';
import { createFakeDockerEngine } from '../../src/docker/fake.js';
import { filterEventsForContainer } from '../../src/collectors/index.js';

describe('FakeDockerEngine', () => {
  it('returns normalized environment and container models', async () => {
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
      logs: {
        'container-123': 'password=hidden',
      },
    });

    const environment = await engine.info();
    const containers = await engine.listContainers();
    const logs = await engine.containerLogs('container-123');

    expect(environment.api_version).toBe('1.45');
    expect(containers).toHaveLength(1);
    expect(logs.logs).toContain('[REDACTED]');
  });

  it('supports deterministic injected failures', async () => {
    const engine = createFakeDockerEngine({ failOn: ['info'] });
    await expect(engine.info()).rejects.toMatchObject({ code: 'INJECTED_FAILURE' });
  });

  it('filters daemon-wide events to the requested container', () => {
    const events = [
      { type: 'container', action: 'die', actor: { id: 'abcdef1234567890' }, attributes: {} },
      { type: 'container', action: 'die', actor: { id: '9999999999999999' }, attributes: {} },
    ];
    expect(filterEventsForContainer(events, 'abcdef123456')).toHaveLength(1);
  });
});
