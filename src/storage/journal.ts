import { existsSync, mkdirSync, statSync } from 'node:fs';
import { dirname } from 'node:path';
import Database from 'better-sqlite3';
import type {
  DockerEvent,
  DockerEventCollection,
  EnvironmentSnapshot,
  SnapshotDiff,
} from '../models/index.js';
import { isSecretEnvName, redactCredentials } from '../util/redaction.js';
import { redactSnapshotForShare } from '../util/privacy.js';
import type { StorageConfig } from '../config.js';

const MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024;
const MAX_EVENT_ATTRIBUTES_BYTES = 64 * 1024;
const ENFORCEMENT_BATCH_SIZE = 250;
const CHECKPOINT_ATTEMPTS = 3;
const VACUUM_ATTEMPTS = 3;
const DEFAULT_BUSY_TIMEOUT_MS = 5000;
const CHECKPOINT_BUSY_TIMEOUT_MS = 100;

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
  wal_bytes: number;
  total_bytes: number;
  max_db_bytes: number;
  retention_days: number;
  storage_limit_enforced: boolean;
  storage_limit_reason?: string;
}

export class SnapshotTooLargeError extends Error {
  constructor(
    public readonly sizeBytes: number,
    public readonly maxBytes: number
  ) {
    super(`Snapshot is too large: ${sizeBytes} bytes exceeds ${maxBytes} bytes`);
    this.name = 'SnapshotTooLargeError';
  }
}

export class SnapshotSerializationError extends Error {
  constructor(public readonly reason: string) {
    super(`Snapshot could not be serialized: ${reason}`);
    this.name = 'SnapshotSerializationError';
  }
}

export class CorruptSnapshotError extends Error {
  constructor(
    public readonly snapshotId: string,
    public readonly reason: string
  ) {
    super(`Stored snapshot ${snapshotId} is corrupted: ${reason}`);
    this.name = 'CorruptSnapshotError';
  }
}

export class SnapshotIntegrityError extends Error {
  constructor(
    public readonly snapshotId: string,
    public readonly reason: string
  ) {
    super(`Stored snapshot ${snapshotId} failed integrity verification: ${reason}`);
    this.name = 'SnapshotIntegrityError';
  }
}

export class StorageLimitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'StorageLimitError';
  }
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
  private storageLimitEnforced = true;
  private storageLimitReason: string | undefined;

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
    let recorded = 0;
    this.writeWithEnforcement(() => {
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
        const attributesJson = JSON.stringify(normalizedAttributes);
        if (Buffer.byteLength(attributesJson, 'utf8') > MAX_EVENT_ATTRIBUTES_BYTES) {
          // Record a gap instead of dropping the event silently: the event is
          // unrepresentable in the schema, but the collection did not complete
          // cleanly and the gap must be visible in status().
          this.recordGap(
            'event_attributes_too_large',
            `event=${event.id ?? 'unknown'} type=${event.type.slice(0, 64)} action=${event.action.slice(0, 64)} ` +
              `attributes_bytes=${Buffer.byteLength(attributesJson, 'utf8')} exceeds ${MAX_EVENT_ATTRIBUTES_BYTES}`
          );
          continue;
        }
        const result = insert.run(
          crypto.randomUUID(),
          event.type.slice(0, 64),
          event.action.slice(0, 64),
          actorId?.slice(0, 128) ?? null,
          event.time ?? null,
          event.time_nano ?? null,
          attributesJson,
          new Date().toISOString()
        );
        if (result.changes === 1) recorded++;
      }
    }, this.config.strictStorageLimit === true);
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
    let payloadJson: string;
    try {
      payloadJson = JSON.stringify(payload);
    } catch (error) {
      throw new SnapshotSerializationError(
        error instanceof Error ? error.message : 'JSON serialization failed'
      );
    }
    if (typeof payloadJson !== 'string') {
      throw new SnapshotSerializationError('payload does not serialize to a JSON string');
    }
    // Enforce the limit on the exact UTF-8 bytes that will be stored, before any
    // insert, so a too-large snapshot can never leave a partial or truncated row.
    const payloadBytes = Buffer.byteLength(payloadJson, 'utf8');
    if (payloadBytes > MAX_SNAPSHOT_BYTES) {
      throw new SnapshotTooLargeError(payloadBytes, MAX_SNAPSHOT_BYTES);
    }
    const snapshot = {
      snapshot_id: crypto.randomUUID(),
      captured_at: new Date().toISOString(),
      payload,
    };
    this.writeWithEnforcement(() => {
      this.db
        .prepare(
          `
          INSERT INTO snapshots(snapshot_id,captured_at,payload_json)
          VALUES(?,?,?)
          `
        )
        .run(snapshot.snapshot_id, snapshot.captured_at, payloadJson);
    }, this.config.strictStorageLimit === true);
    // Never trust the write: read the row back and require that it parses and
    // re-serializes to exactly the bytes that were serialized.
    this.verifySnapshot(snapshot.snapshot_id, payloadJson);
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
    // Fails fast on the first corrupt row. Corruption is reported via
    // CorruptSnapshotError instead of being silently skipped or dropped.
    return rows.map((row) => this.parseSnapshotRow(row));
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
    return this.parseSnapshotRow(row);
  }

  private parseSnapshotRow(row: {
    snapshot_id: string;
    captured_at: string;
    payload_json: string;
  }): EnvironmentSnapshot {
    let payload: unknown;
    try {
      payload = JSON.parse(row.payload_json);
    } catch (error) {
      throw new CorruptSnapshotError(
        row.snapshot_id,
        `invalid JSON (${Buffer.byteLength(row.payload_json, 'utf8')} bytes): ${
          error instanceof Error ? error.message : 'unable to parse payload_json'
        }`
      );
    }
    return {
      snapshot_id: row.snapshot_id,
      captured_at: row.captured_at,
      payload,
    };
  }

  private verifySnapshot(snapshotId: string, expectedJson: string): void {
    const row = this.db
      .prepare('SELECT payload_json FROM snapshots WHERE snapshot_id=?')
      .get(snapshotId) as { payload_json: string } | undefined;
    if (!row) {
      this.deleteSnapshotQuietly(snapshotId);
      throw new SnapshotIntegrityError(snapshotId, 'row is missing after insert');
    }
    if (row.payload_json !== expectedJson) {
      this.deleteSnapshotQuietly(snapshotId);
      throw new SnapshotIntegrityError(
        snapshotId,
        `stored payload differs from the serialized payload (expected ${Buffer.byteLength(
          expectedJson,
          'utf8'
        )} bytes, found ${Buffer.byteLength(row.payload_json, 'utf8')})`
      );
    }
    let reserialized: string;
    try {
      const parsed: unknown = JSON.parse(row.payload_json);
      reserialized = JSON.stringify(parsed);
    } catch (error) {
      this.deleteSnapshotQuietly(snapshotId);
      throw new SnapshotIntegrityError(
        snapshotId,
        `stored payload is not valid JSON: ${error instanceof Error ? error.message : 'unknown error'}`
      );
    }
    if (reserialized !== expectedJson) {
      this.deleteSnapshotQuietly(snapshotId);
      throw new SnapshotIntegrityError(
        snapshotId,
        're-serializing the stored payload does not match the serialized payload'
      );
    }
  }

  private deleteSnapshotQuietly(snapshotId: string): void {
    try {
      this.db.prepare('DELETE FROM snapshots WHERE snapshot_id=?').run(snapshotId);
    } catch {
      // Best-effort cleanup; the integrity error is the actionable failure.
    }
  }

  compareSnapshots(
    baseId: string,
    comparisonId: string,
    options: { share?: boolean } = {}
  ): SnapshotDiff | null {
    const base = this.getSnapshot(baseId);
    const comparison = this.getSnapshot(comparisonId);
    if (!base || !comparison) return null;
    const baseSnapshot = (options.share ? redactSnapshotForShare(base) : base) as typeof base;
    const comparisonSnapshot = (
      options.share ? redactSnapshotForShare(comparison) : comparison
    ) as typeof comparison;
    const basePayload = baseSnapshot.payload;
    const comparisonPayload = comparisonSnapshot.payload;
    return {
      base_snapshot_id: baseId,
      comparison_snapshot_id: comparisonId,
      changes: diffUnknown(basePayload, comparisonPayload),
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
    const disk = this.getDiskUsage();
    return {
      enabled: true,
      db_path: this.config.dbPath,
      event_count: eventCount,
      snapshot_count: snapshotCount,
      gap_count: gapCount,
      integrity,
      db_bytes: disk.dbBytes,
      wal_bytes: disk.walBytes,
      total_bytes: disk.totalBytes,
      max_db_bytes: this.config.maxDbBytes,
      retention_days: this.config.retentionDays,
      storage_limit_enforced: this.storageLimitEnforced,
      storage_limit_reason: this.storageLimitReason,
    };
  }

  deleteAll(): void {
    this.db.exec(`
      DELETE FROM events;
      DELETE FROM recording_gaps;
      DELETE FROM snapshots;
    `);
    this.checkpointWithRetry();
    try {
      // VACUUM reclaims space and resets the database file size
      this.db.exec('VACUUM');
    } catch {
      // Enforcement below reports honestly if the file cannot be compacted.
    }
    this.enforceDatabaseLimit();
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

  private enforceDatabaseLimit(
    options: { vacuum: boolean; checkpoint: boolean } = { vacuum: true, checkpoint: true }
  ): void {
    let checkpointResult = options.checkpoint ? this.checkpointWithRetry() : { busy: false };
    let disk = this.getDiskUsage();
    if (disk.totalBytes <= this.config.maxDbBytes) {
      this.storageLimitEnforced = true;
      this.storageLimitReason = undefined;
      return;
    }

    let snapshotsDeleted = 0;
    let eventsDeleted = 0;
    let snapshotsExhausted = false;
    let attemptedVacuum = false;
    let vacuumed = false;

    // Delete in batches: oldest snapshots first (never the newest row), then
    // oldest events (never the newest row), re-measuring after each batch.
    while (disk.totalBytes > this.config.maxDbBytes) {
      if (!snapshotsExhausted) {
        const deleted = this.deleteOldestSnapshots(ENFORCEMENT_BATCH_SIZE);
        if (deleted > 0) {
          snapshotsDeleted += deleted;
          checkpointResult = this.checkpointWithRetry();
          disk = this.getDiskUsage();
          if (disk.totalBytes <= this.config.maxDbBytes) {
            this.storageLimitEnforced = true;
            this.storageLimitReason = undefined;
            return;
          }
          continue;
        }
        snapshotsExhausted = true;
      }

      const deleted = this.deleteOldestEvents(ENFORCEMENT_BATCH_SIZE);
      if (deleted === 0) break;
      eventsDeleted += deleted;
      checkpointResult = this.checkpointWithRetry();
      disk = this.getDiskUsage();
      if (disk.totalBytes <= this.config.maxDbBytes) {
        this.storageLimitEnforced = true;
        this.storageLimitReason = undefined;
        return;
      }
    }

    if (disk.totalBytes > this.config.maxDbBytes) {
      const freelist =
        (this.db.pragma('freelist_count') as Array<{ freelist_count: number }>)[0]
          ?.freelist_count ?? 0;
      if (options.vacuum && (snapshotsDeleted + eventsDeleted > 0 || freelist > 0)) {
        attemptedVacuum = true;
        vacuumed = this.vacuumSafely();
        if (vacuumed) {
          checkpointResult = this.checkpointWithRetry();
          disk = this.getDiskUsage();
        }
      }
    }

    if (disk.totalBytes <= this.config.maxDbBytes) {
      this.storageLimitEnforced = true;
      this.storageLimitReason = undefined;
      return;
    }

    const snapshotCount = this.countRows('snapshots');
    const eventCount = this.countRows('events');
    const notes: string[] = [];
    if (checkpointResult.busy) notes.push('WAL checkpoint is still busy');
    if (attemptedVacuum && !vacuumed) notes.push('VACUUM could not be completed');
    this.storageLimitEnforced = false;
    this.storageLimitReason =
      `Storage limit cannot be enforced: measured total disk usage is ${disk.totalBytes} bytes ` +
      `(db ${disk.dbBytes}, wal ${disk.walBytes}, shm ${disk.shmBytes}), above the ` +
      `${this.config.maxDbBytes}-byte limit, with ${snapshotCount} snapshot(s) and ${eventCount} ` +
      `event(s) remaining after deleting ${snapshotsDeleted} snapshot(s) and ${eventsDeleted} ` +
      `event(s) while retaining the most recently inserted snapshot and event.` +
      (notes.length > 0 ? ` ${notes.join(' ')}` : '') +
      ` The retained rows and SQLite's minimum database footprint exceed the limit.`;
  }

  private writeWithEnforcement(writable: () => void, strict: boolean): void {
    if (!strict) {
      writable();
      this.prune();
      this.enforceDatabaseLimit({ vacuum: true, checkpoint: true });
      return;
    }

    // Compact first if the database is already over the limit so the
    // post-write check below measures a compact file rather than free pages.
    this.checkpointWithRetry();
    if (this.getDiskUsage().totalBytes > this.config.maxDbBytes) {
      this.vacuumSafely();
      this.checkpointWithRetry();
    }

    const run = this.db.transaction(() => {
      writable();
      this.prune();
      this.enforceStrictLimitInTransaction();
    });

    try {
      run();
    } catch (error) {
      if (error instanceof StorageLimitError) {
        // The transaction rolled back the insert and any pruning.
        this.storageLimitEnforced = false;
        this.storageLimitReason = error.message;
        throw error;
      }
      throw error;
    }

    // Committed with the retained rows fitting after compaction. Physically
    // compact now; report honestly if compaction itself is unavailable, but
    // never leave the committed write unenforced silently.
    this.checkpointWithRetry();
    this.vacuumSafely();
    this.checkpointWithRetry();
    const disk = this.getDiskUsage();
    if (disk.totalBytes <= this.config.maxDbBytes) {
      this.storageLimitEnforced = true;
      this.storageLimitReason = undefined;
      return;
    }
    const usage = this.getCompactionUsage();
    this.storageLimitEnforced = false;
    this.storageLimitReason =
      usage.totalEstimate <= this.config.maxDbBytes
        ? 'Storage limit is satisfied by the retained rows, but VACUUM could not compact the database file; free pages remain. Run compaction/VACUUM to reclaim them.'
        : `Storage limit cannot be enforced: measured total disk usage is ${disk.totalBytes} bytes ` +
          `(db ${disk.dbBytes}, wal ${disk.walBytes}, shm ${disk.shmBytes}), above the ` +
          `${this.config.maxDbBytes}-byte limit after pruning and compaction.`;
  }

  private enforceStrictLimitInTransaction(): void {
    for (;;) {
      const usage = this.getCompactionUsage();
      if (usage.totalEstimate <= this.config.maxDbBytes) {
        this.storageLimitEnforced = true;
        this.storageLimitReason = undefined;
        return;
      }
      const deletedSnapshots = this.deleteOldestSnapshots(ENFORCEMENT_BATCH_SIZE);
      const deletedEvents = this.deleteOldestEvents(ENFORCEMENT_BATCH_SIZE);
      if (deletedSnapshots === 0 && deletedEvents === 0) break;
    }
    const usage = this.getCompactionUsage();
    const snapshotCount = this.countRows('snapshots');
    const eventCount = this.countRows('events');
    this.storageLimitEnforced = false;
    this.storageLimitReason =
      `Storage limit cannot be enforced: the retained ${snapshotCount} snapshot(s) and ${eventCount} ` +
      `event(s), including the newest row of each table, require about ${usage.totalEstimate} bytes ` +
      `(db pages ${usage.usedBytes}, WAL ${usage.walBytes}) above the ` +
      `${this.config.maxDbBytes}-byte limit.`;
    throw new StorageLimitError(this.storageLimitReason);
  }

  private getCompactionUsage(): { usedBytes: number; walBytes: number; totalEstimate: number } {
    const pageCount = Number(
      (this.db.pragma('page_count') as Array<{ page_count: number }>)[0]?.page_count ?? 0
    );
    const freelist = Number(
      (this.db.pragma('freelist_count') as Array<{ freelist_count: number }>)[0]?.freelist_count ??
        0
    );
    const pageSize = Number(
      (this.db.pragma('page_size') as Array<{ page_size: number }>)[0]?.page_size ?? 4096
    );
    const usedBytes = Math.max(0, pageCount - freelist) * pageSize;
    const walBytes = this.getDiskUsage().walBytes;
    return { usedBytes, walBytes, totalEstimate: usedBytes + walBytes };
  }

  private checkpointWithRetry(): { busy: boolean } {
    const current = this.db.pragma('busy_timeout') as Array<{ timeout: number }>;
    const previousTimeout = current[0]?.timeout ?? DEFAULT_BUSY_TIMEOUT_MS;
    let busy = false;
    // Bound how long a checkpoint waits for readers/writers so enforcement
    // cannot stall for the connection-wide busy timeout when another connection
    // holds a lock. The timeout is restored afterwards.
    this.db.pragma(`busy_timeout = ${CHECKPOINT_BUSY_TIMEOUT_MS}`);
    try {
      for (let attempt = 0; attempt < CHECKPOINT_ATTEMPTS; attempt++) {
        try {
          const result = this.db.pragma('wal_checkpoint(TRUNCATE)') as unknown;
          if (!this.checkpointIsBusy(result)) return { busy: false };
          busy = true;
        } catch {
          busy = true;
        }
      }
    } finally {
      this.db.pragma(`busy_timeout = ${previousTimeout}`);
    }
    return { busy };
  }

  private checkpointIsBusy(result: unknown): boolean {
    const candidate = (Array.isArray(result) ? result[0] : result) as
      { busy?: number | boolean } | undefined;
    return candidate?.busy ? true : false;
  }

  private vacuumSafely(): boolean {
    for (let attempt = 0; attempt < VACUUM_ATTEMPTS; attempt++) {
      try {
        this.db.exec('VACUUM');
        return true;
      } catch {
        // Retry once the WAL checkpoint releases any reader/writer lock.
        this.checkpointWithRetry();
      }
    }
    return false;
  }

  private deleteOldestSnapshots(limit: number): number {
    if (limit <= 0) return 0;
    const result = this.db
      .prepare(
        `
      DELETE FROM snapshots
      WHERE rowid IN (
        SELECT rowid FROM snapshots
        WHERE rowid != (SELECT MAX(rowid) FROM snapshots)
        ORDER BY captured_at ASC, rowid ASC
        LIMIT ?
      )
    `
      )
      .run(limit);
    return result.changes;
  }

  private deleteOldestEvents(limit: number): number {
    if (limit <= 0) return 0;
    const result = this.db
      .prepare(
        `
      DELETE FROM events
      WHERE rowid IN (
        SELECT rowid FROM events
        WHERE rowid != (SELECT MAX(rowid) FROM events)
        ORDER BY recorded_at ASC, rowid ASC
        LIMIT ?
      )
    `
      )
      .run(limit);
    return result.changes;
  }

  private countRows(table: 'snapshots' | 'events'): number {
    const row = this.db.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get() as {
      count: number;
    };
    return row.count;
  }

  private getDiskUsage(): {
    dbBytes: number;
    walBytes: number;
    shmBytes: number;
    totalBytes: number;
  } {
    const size = (path: string): number => (existsSync(path) ? statSync(path).size : 0);
    const dbBytes = size(this.config.dbPath);
    const walBytes = size(`${this.config.dbPath}-wal`);
    const shmBytes = size(`${this.config.dbPath}-shm`);
    return {
      dbBytes,
      walBytes,
      shmBytes,
      totalBytes: dbBytes + walBytes + shmBytes,
    };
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
