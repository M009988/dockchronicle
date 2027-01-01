import { mkdirSync, statSync } from 'node:fs';
import { dirname } from 'node:path';
import Database from 'better-sqlite3';
import type {
  DockerEvent,
  DockerEventCollection,
  EnvironmentSnapshot,
  SnapshotDiff,
} from '../models/index.js';
import { isSecretEnvName, redactCredentials } from '../util/redaction.js';
import type { StorageConfig } from '../config.js';

interface StoredEventRow {
  id: string;
  event_type: string;
  action: string;
  container_id: string | null;
  event_time: string | null;
  time_nano: number | null;
  attributes_json: string;
  recorded_at: string;
}

export interface RecordingStatus {
  enabled: boolean;
  db_path: string;
  event_count: number;
  snapshot_count: number;
  gap_count: number;
  integrity: 'ok' | 'error';
  db_bytes: number;
  max_db_bytes: number;
  retention_days: number;
}

function redactAttributes(attributes: Record<string, string>): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(attributes)) {
    result[key] = isSecretEnvName(key) ? '[REDACTED]' : redactCredentials(value);
  }
  return result;
}

export class DockChronicleJournal {
  private readonly db: Database.Database;

  constructor(private readonly config: StorageConfig) {
    if (!config.recordEvents) {
      throw new Error('DockChronicle journal is disabled');
    }
    mkdirSync(dirname(config.dbPath), { recursive: true });
    this.db = new Database(config.dbPath, { timeout: 5000 });
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('foreign_keys = ON');
    this.db.pragma('busy_timeout = 5000');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schema_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        action TEXT NOT NULL,
        container_id TEXT,
        event_time TEXT,
        time_nano INTEGER,
        attributes_json TEXT NOT NULL,
        recorded_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS events_container_time
        ON events(container_id, event_time);
      CREATE TABLE IF NOT EXISTS recording_gaps (
        id TEXT PRIMARY KEY,
        started_at TEXT NOT NULL,
        ended_at TEXT,
        reason TEXT NOT NULL,
        details TEXT
      );
      CREATE TABLE IF NOT EXISTS snapshots (
        snapshot_id TEXT PRIMARY KEY,
        captured_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
      INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('schema_version', '1');
    `);
  }

  recordEvents(collection: DockerEventCollection, containerId?: string): number {
    if (!collection.complete) {
      this.recordGap(
        collection.reason ?? 'interrupted',
        `${collection.dropped_frames} malformed/dropped frames; ${collection.dropped_events} dropped events`
      );
    }

    const insert = this.db.prepare(`
      INSERT OR IGNORE INTO events(
        id,event_type,action,container_id,event_time,time_nano,attributes_json,recorded_at
      ) VALUES(?,?,?,?,?,?,?,?)
    `);
    let recorded = 0;
    for (const event of collection.events) {
      const actorId = event.actor?.id ?? containerId;
      const attributes = redactAttributes(event.attributes);
      const actorAttributes = event.actor?.attributes
        ? redactAttributes(event.actor.attributes)
        : undefined;
      const normalizedAttributes = {
        ...attributes,
        ...(actorAttributes ? { 'actor.attributes': JSON.stringify(actorAttributes) } : {}),
      };
      const result = insert.run(
        crypto.randomUUID(),
        event.type.slice(0, 64),
        event.action.slice(0, 64),
        actorId?.slice(0, 128) ?? null,
        event.time ?? null,
        event.time_nano ?? null,
        JSON.stringify(normalizedAttributes).slice(0, 64 * 1024),
        new Date().toISOString()
      );
      if (result.changes === 1) recorded++;
    }
    this.prune();
    this.enforceDatabaseLimit();
    return recorded;
  }

  recordGap(reason: string, details: string): string {
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `
      INSERT INTO recording_gaps(id,started_at,ended_at,reason,details)
      VALUES(?,?,?,?,?)
    `
      )
      .run(id, now, now, reason.slice(0, 64), details.slice(0, 1024));
    return id;
  }

  captureSnapshot(payload: unknown): EnvironmentSnapshot {
    const snapshot = {
      snapshot_id: crypto.randomUUID(),
      captured_at: new Date().toISOString(),
      payload,
    };
    this.db
      .prepare(
        `
      INSERT INTO snapshots(snapshot_id,captured_at,payload_json)
      VALUES(?,?,?)
    `
      )
      .run(
        snapshot.snapshot_id,
        snapshot.captured_at,
        JSON.stringify(payload).slice(0, 2 * 1024 * 1024)
      );
    this.prune();
    this.enforceDatabaseLimit();
    return snapshot;
  }

  listSnapshots(limit = 50): EnvironmentSnapshot[] {
    const rows = this.db
      .prepare(
        `
      SELECT snapshot_id,captured_at,payload_json
      FROM snapshots
      ORDER BY captured_at DESC
      LIMIT ?
    `
      )
      .all(Math.max(1, Math.min(limit, 500))) as Array<{
      snapshot_id: string;
      captured_at: string;
      payload_json: string;
    }>;
    return rows.map((row) => ({
      snapshot_id: row.snapshot_id,
      captured_at: row.captured_at,
      payload: JSON.parse(row.payload_json),
    }));
  }

  getSnapshot(snapshotId: string): EnvironmentSnapshot | null {
    const row = this.db
      .prepare(
        `
      SELECT snapshot_id,captured_at,payload_json
      FROM snapshots
      WHERE snapshot_id=?
    `
      )
      .get(snapshotId) as
      | {
          snapshot_id: string;
          captured_at: string;
          payload_json: string;
        }
      | undefined;
    if (!row) return null;
    return {
      snapshot_id: row.snapshot_id,
      captured_at: row.captured_at,
      payload: JSON.parse(row.payload_json),
    };
  }

  compareSnapshots(baseId: string, comparisonId: string): SnapshotDiff | null {
    const base = this.getSnapshot(baseId);
    const comparison = this.getSnapshot(comparisonId);
    if (!base || !comparison) return null;
    return {
      base_snapshot_id: baseId,
      comparison_snapshot_id: comparisonId,
      changes: diffUnknown(base.payload, comparison.payload),
    };
  }

  getEvents(containerId?: string, limit = 200): DockerEvent[] {
    const boundedLimit = Math.max(1, Math.min(limit, 500));
    const rows = containerId
      ? (this.db
          .prepare(
            `
          SELECT id,event_type,action,container_id,event_time,time_nano,attributes_json,recorded_at
          FROM events
          WHERE container_id=?
          ORDER BY recorded_at DESC
          LIMIT ?
        `
          )
          .all(containerId, boundedLimit) as unknown as StoredEventRow[])
      : (this.db
          .prepare(
            `
          SELECT id,event_type,action,container_id,event_time,time_nano,attributes_json,recorded_at
          FROM events
          ORDER BY recorded_at DESC
          LIMIT ?
        `
          )
          .all(boundedLimit) as unknown as StoredEventRow[]);
    return rows.map((row) => ({
      id: row.id,
      type: row.event_type,
      action: row.action,
      actor: row.container_id ? { id: row.container_id } : undefined,
      time: row.event_time ?? undefined,
      time_nano: row.time_nano ?? undefined,
      attributes: JSON.parse(row.attributes_json),
    }));
  }

  status(): RecordingStatus {
    const eventCount = (
      this.db.prepare('SELECT COUNT(*) AS count FROM events').get() as { count: number }
    ).count;
    const snapshotCount = (
      this.db.prepare('SELECT COUNT(*) AS count FROM snapshots').get() as { count: number }
    ).count;
    const gapCount = (
      this.db.prepare('SELECT COUNT(*) AS count FROM recording_gaps').get() as { count: number }
    ).count;
    let integrity: 'ok' | 'error' = 'ok';
    try {
      const result = this.db.pragma('quick_check') as Array<{ quick_check: string }>;
      if (result[0]?.quick_check !== 'ok') integrity = 'error';
    } catch {
      integrity = 'error';
    }
    let dbBytes = 0;
    try {
      dbBytes = statSync(this.config.dbPath).size;
    } catch {
      dbBytes = 0;
    }
    return {
      enabled: true,
      db_path: this.config.dbPath,
      event_count: eventCount,
      snapshot_count: snapshotCount,
      gap_count: gapCount,
      integrity,
      db_bytes: dbBytes,
      max_db_bytes: this.config.maxDbBytes,
      retention_days: this.config.retentionDays,
    };
  }

  deleteAll(): void {
    this.db.exec(`
      DELETE FROM events;
      DELETE FROM recording_gaps;
      DELETE FROM snapshots;
      PRAGMA optimize;
    `);
  }

  close(): void {
    this.db.close();
  }

  private prune(): void {
    const cutoff = new Date(
      Date.now() - this.config.retentionDays * 24 * 60 * 60 * 1000
    ).toISOString();
    this.db.prepare('DELETE FROM events WHERE recorded_at < ?').run(cutoff);
    this.db.prepare('DELETE FROM snapshots WHERE captured_at < ?').run(cutoff);
  }

  private enforceDatabaseLimit(): void {
    let dbBytes = 0;
    try {
      dbBytes = statSync(this.config.dbPath).size;
    } catch {
      return;
    }
    if (dbBytes <= this.config.maxDbBytes) return;
    const rows = this.db
      .prepare(
        `
      SELECT snapshot_id,captured_at FROM snapshots ORDER BY captured_at ASC LIMIT 100
    `
      )
      .all() as Array<{ snapshot_id: string }>;
    for (const row of rows) {
      this.db.prepare('DELETE FROM snapshots WHERE snapshot_id=?').run(row.snapshot_id);
      try {
        dbBytes = statSync(this.config.dbPath).size;
      } catch {
        break;
      }
      if (dbBytes <= this.config.maxDbBytes) return;
    }
    const events = this.db
      .prepare(
        `
      SELECT id FROM events ORDER BY recorded_at ASC LIMIT 100
    `
      )
      .all() as Array<{ id: string }>;
    for (const row of events) {
      this.db.prepare('DELETE FROM events WHERE id=?').run(row.id);
      try {
        dbBytes = statSync(this.config.dbPath).size;
      } catch {
        break;
      }
      if (dbBytes <= this.config.maxDbBytes) return;
    }
  }
}

function diffUnknown(
  base: unknown,
  comparison: unknown,
  path = '$'
): Array<{
  path: string;
  base?: unknown;
  comparison?: unknown;
}> {
  if (Object.is(base, comparison)) return [];
  if (
    typeof base !== 'object' ||
    base === null ||
    typeof comparison !== 'object' ||
    comparison === null ||
    Array.isArray(base) ||
    Array.isArray(comparison)
  ) {
    return [{ path, base, comparison }];
  }
  const keys = new Set([
    ...Object.keys(base as Record<string, unknown>),
    ...Object.keys(comparison as Record<string, unknown>),
  ]);
  const changes: Array<{ path: string; base?: unknown; comparison?: unknown }> = [];
  for (const key of [...keys].sort()) {
    changes.push(
      ...diffUnknown(
        (base as Record<string, unknown>)[key],
        (comparison as Record<string, unknown>)[key],
        `${path}.${key}`
      )
    );
  }
  return changes;
}
