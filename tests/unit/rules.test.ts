import { describe, expect, it } from 'vitest';
import {
  ruleConfirmedOom,
  ruleHealthCheckFailure,
  ruleRepeatedAbnormalExit,
  ruleRestartLoop,
} from '../../src/analysis/rules.js';
import type { ContainerInspection, DockerEvent } from '../../src/models/index.js';

const inspection = (overrides: Partial<ContainerInspection> = {}): ContainerInspection =>
  ({
    id: 'container-123',
    name: 'api',
    image: 'api:latest',
    state: {
      status: 'running',
      running: true,
      paused: false,
      restarting: false,
    },
    ...overrides,
  }) as ContainerInspection;

describe('Phase 1 diagnostic rules', () => {
  it('confirms OOM only when state and event evidence agree', () => {
    const finding = ruleConfirmedOom(
      { containerId: 'container-123', now: '2027-01-01T00:00:00.000Z' },
      inspection({
        state: {
          status: 'exited',
          running: false,
          paused: false,
          restarting: false,
          oom_killed: true,
          exit_code: 137,
        },
      }),
      [
        {
          type: 'container',
          action: 'oom',
          attributes: {},
        },
      ] as DockerEvent[]
    );

    expect(finding?.confidence).toBe('confirmed');
    expect(finding?.rule_id).toBe('confirmed-oom');
  });

  it('does not report restart-loop for an isolated restart', () => {
    const finding = ruleRestartLoop(
      { containerId: 'container-123', now: '2027-01-01T00:00:00.000Z' },
      inspection({ restart_count: 1 }),
      []
    );

    expect(finding).toBeNull();
  });

  it('reports a restart loop from count and restarting state', () => {
    const finding = ruleRestartLoop(
      { containerId: 'container-123', now: '2027-01-01T00:00:00.000Z' },
      inspection({
        restart_count: 3,
        state: {
          status: 'restarting',
          running: false,
          paused: false,
          restarting: true,
        },
      }),
      []
    );

    expect(finding?.confidence).toBe('confirmed');
  });

  it('reports unhealthy Docker health-status events', () => {
    const finding = ruleHealthCheckFailure(
      { containerId: 'container-123', now: '2027-01-01T00:00:00.000Z' },
      inspection(),
      [{ type: 'container', action: 'health_status', attributes: { health_status: 'unhealthy' } }]
    );
    expect(finding?.rule_id).toBe('health-check-failure');
  });

  it('reports repeated abnormal container exits', () => {
    const finding = ruleRepeatedAbnormalExit(
      { containerId: 'container-123', now: '2027-01-01T00:00:00.000Z' },
      inspection(),
      [1, 2, 3].map(() => ({
        type: 'container',
        action: 'die',
        attributes: { exitCode: '137' },
      }))
    );
    expect(finding?.confidence).toBe('likely');
  });

  it('uses actual evidence IDs and never assigns unrelated evidence', () => {
    const finding = ruleConfirmedOom(
      {
        containerId: 'container-123',
        now: '2027-01-01T00:00:00.000Z',
        inspectionEvidenceId: '67c5e6d4-7ed7-4c1e-9201-ef29dfb5e001',
        eventEvidenceId: '67c5e6d4-7ed7-4c1e-9201-ef29dfb5e002',
      },
      inspection({
        state: {
          status: 'exited',
          running: false,
          paused: false,
          restarting: false,
          oom_killed: true,
          exit_code: 137,
        },
      }),
      [{ type: 'container', action: 'oom', attributes: {} }]
    );
    expect(finding?.evidence_ids).toContain('67c5e6d4-7ed7-4c1e-9201-ef29dfb5e001');
    expect(finding?.evidence_ids).toContain('67c5e6d4-7ed7-4c1e-9201-ef29dfb5e002');
  });
});
