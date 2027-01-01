/**
 * Deterministic diagnostic rules (Phase 1).
 *
 * Rules produce DiagnosticFinding values. Every finding cites evidence IDs
 * and is classified as observed fact, rule-based inference, or missing/unknown
 * evidence. Confidence is categorical (confirmed/likely/possible/unknown),
 * never a fabricated statistical percentage.
 *
 * Phase 1 rules:
 *  - restart-loop: container is restarting repeatedly.
 *  - confirmed-oom: OOM termination corroborated by an OOM event + OOMKilled state.
 */

import type {
  DockerEvent,
  ContainerInspection,
  DiagnosticFinding,
  EvidenceRecord,
} from '../models/index.js';

const RULE_RESTART_LOOP = 'restart-loop';
const RULE_CONFIRMED_OOM = 'confirmed-oom';
const RULE_SUSPECTED_OOM = 'suspected-oom';

export interface RuleContext {
  containerId: string;
  containerName?: string;
  inspection: ContainerInspection;
  events: DockerEvent[];
  evidence: EvidenceRecord[];
  now: string;
}

function finding(
  ctx: ContainerFindingCtx,
  opts: {
    ruleId: string;
    title: string;
    severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
    confidence: 'confirmed' | 'likely' | 'possible' | 'unknown';
    explanation: string;
    observedFacts: string[];
    evidenceIds: string[];
    alternatives?: string[];
    nextSteps: string[];
  },
): DiagnosticFinding {
  return {
    finding_id: crypto.randomUUID(),
    rule_id: opts.ruleId,
    title: opts.title,
    severity: opts.severity,
    confidence: opts.confidence,
    explanation: opts.explanation,
    observed_facts: opts.observedFacts,
    evidence_ids: opts.evidenceIds,
    timestamps: {
      observed_at: ctx.now,
      first_seen: undefined,
      last_seen: undefined,
    },
    affected_entities: [{ type: 'container', id: ctx.containerId, name: ctx.containerName }],
    alternative_possibilities: opts.alternatives ?? [],
    recommended_next_steps: opts.nextSteps,
  };
}

export interface ContainerFindingCtx {
  containerId: string;
  containerName?: string;
  now: string;
}

/** OOM-related event types/actions observed in Docker events. */

function isOomEvent(e: DockerEvent): boolean {
  const action = (e.action ?? '').toLowerCase();
  const attrs = e.attributes ?? {};
  const exitCode = attrs['exitCode'] ?? attrs['exit_code'];
  const isOom = action === 'oom' || /oom/i.test((e.attributes?.from ?? '') + '');
  return isOom || (action === 'die' && String(exitCode) === '137');
}

/**
 * Rule: confirmed-oom.
 *
 * Requires corroborating evidence: a container state showing OOMKilled=true
 * AND a Docker event indicating OOM termination. Exit code 137 alone is NOT
 * sufficient (it can also be SIGKILL from memory pressure or the kernel).
 */
export function ruleConfirmedOom(ctx: ContainerFindingCtx, inspection: ContainerInspection, events: DockerEvent[]): DiagnosticFinding | null {
  const oomKilled = Boolean(inspection.state?.oom_killed);
  const exitCode = inspection.state?.exit_code;
  const oomEvents = events.filter(isOomEvent);

  const observedFacts: string[] = [];
  const evidenceIds: string[] = [];

  if (oomKilled) {
    observedFacts.push('Container state reports OOMKilled=true.');
    evidenceIds.push('inspection:state.oom_killed');
  }
  if (exitCode === 137) {
    observedFacts.push('Container exited with code 137 (SIGKILL).');
    evidenceIds.push('inspection:state.exit_code');
  }
  if (oomEvents.length > 0) {
    observedFacts.push(`Docker event stream contains ${oomEvents.length} OOM-related event(s) for this container.`);
    evidenceIds.push(...oomEvents.map(() => 'events:oom'));
  }

  const confirmed = oomKilled && oomEvents.length > 0;

  if (!confirmed && exitCode !== 137 && !oomKilled) return null;

  return finding(
    { containerId: ctx.containerId, containerName: undefined, now: ctx.now },
    {
      ruleId: RULE_CONFIRMED_OOM,
      title: 'Confirmed OOM termination',
      severity: 'high',
      confidence: confirmed ? 'confirmed' : 'likely',
      explanation: confirmed
        ? 'Container state reports OOMKilled=true and the event stream contains an OOM-related termination event. Exit code 137 alone is not treated as confirmation.'
        : 'Container shows an OOM signal (exit code 137 and/or OOMKilled) but lacks full corroboration from both state and event stream.',
      observedFacts: observedFacts,
      evidenceIds: evidenceIds,
      alternatives: confirmed
        ? []
        : [
            'Exit code 137 can also result from the kernel OOM killer acting on a neighboring process, a manual SIGKILL, or a runtime panic.',
            'Memory pressure without a recorded OOM event may not leave an OOMKilled marker.',
          ],
      nextSteps: [
        'Inspect container logs for out-of-memory messages immediately before termination.',
        'Review host and container memory limits (HostConfig.Memory).',
        'Check for recent image or configuration changes that increased memory use.',
      ],
    },
  );
}

/**
 * Rule: restart-loop.
 *
 * A container is in a restart loop when RestartCount is elevated and the
 * state shows restarting=true, or there are repeated start/stop/die events
 * in close succession.
 */
export function ruleRestartLoop(ctx: ContainerFindingCtx, inspection: ContainerInspection, events: DockerEvent[]): DiagnosticFinding | null {
  const restartCount = inspection.restart_count ?? 0;
  const restarting = Boolean(inspection.state?.restarting);

  const restartEvents = events.filter(
    (e) => e.type === 'container' && /^(start|stop|die|restart)$/.test(e.action),
  );

  const observedFacts: string[] = [];
  const evidenceIds: string[] = [];

  if (restartCount > 0) {
    observedFacts.push(`Container has been restarted ${restartCount} time(s).`);
    evidenceIds.push('inspection:restart_count');
  }
  if (restarting) {
    observedFacts.push('Container state is currently restarting.');
    evidenceIds.push('inspection:state.restarting');
  }
  if (restartEvents.length > 0) {
    observedFacts.push(`Event stream shows ${restartEvents.length} start/stop/die/restart event(s).`);
    evidenceIds.push('events:container-lifecycle');
  }

  const inLoop = restartCount >= 3 && restarting;
  const likelyLoop = restartCount >= 1 && restartEvents.length >= 3;

  if (!inLoop && !likelyLoop) return null;

  return finding(
    { containerId: ctx.containerId, containerName: undefined, now: ctx.now },
    {
      ruleId: RULE_RESTART_LOOP,
      title: 'Container restart loop',
      severity: 'medium',
      confidence: inLoop ? 'confirmed' : 'likely',
      explanation: inLoop
        ? `Container has restarted ${restartCount} times and is currently restarting, consistent with a restart loop.`
        : `Container shows repeated lifecycle events (${restartEvents.length}) with ${restartCount} restart(s), suggesting a restart loop.`,
      observedFacts: observedFacts,
      evidenceIds: evidenceIds,
      alternatives: [
        'Restarts may be intentional (e.g. a job that runs to completion with a restart policy).',
        'A recent image or config change may have triggered a one-time crash loop.',
      ],
      nextSteps: [
        'Inspect container logs from the most recent crash to identify the exit cause.',
        'Check the container exit code for each restart.',
        'Review the restart policy (HostConfig.RestartPolicy.Name, MaximumRetryCount).',
        'Look at preceding Docker events (image change, config change, OOM).',
      ],
    },
  );
}

/** Run all Phase 1 diagnostic rules for a container. */
export function runDiagnosticRules(ctx: ContainerFindingCtx, inspection: ContainerInspection, events: DockerEvent[]): DiagnosticFinding[] {
  const findings: DiagnosticFinding[] = [];
  const oom = ruleConfirmedOom(ctx, inspection, events);
  if (oom) findings.push(oom);
  const loop = ruleRestartLoop(ctx, inspection, events);
  if (loop) findings.push(loop);
  return findings;
}

export { RULE_RESTART_LOOP, RULE_CONFIRMED_OOM, RULE_SUSPECTED_OOM };