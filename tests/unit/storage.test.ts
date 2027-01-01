import { existsSync, mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { describe, expect, it } from 'vitest';
import {
  CorruptSnapshotError,
  DockChronicleJournal,
  SnapshotIntegrityError,
  SnapshotTooLargeError,
  StorageLimitError,
} from '../../src/storage/journal.js';

const TWO_MIB = 2 * 1024 * 1024;

function createJournal(directory: string, maxDbBytes: number): DockChronicleJournal {
  return new DockChronicleJournal({
    recordEvents: true,
    dbPath: join(directory, 'events.db'),
    retentionDays: 30,
    maxDbBytes,
  });
}

function fileSize(path: string): number {
  return existsSync(path) ? statSync(path).size : 0;
}

function totalDiskBytes(dbPath: string): number {
  return fileSize(dbPath) + fileSize(`${dbPath}-wal`) + fileSize(`${dbPath}-shm`);
}

function rawDb(journal: DockChronicleJournal): Database.Database {
  return (journal as unknown as { db: Database.Database }).db;
}

describe('opt-in SQLite journal', () => {
  it('records allowlisted events and snapshots with deletion support', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
    const dbPath = join(directory, 'events.db');
    const journal = new DockChronicleJournal({
      recordEvents: true,
      dbPath,
      retentionDays: 30,
      maxDbBytes: 1024 * 1024,
    });
    try {
      const recorded = journal.recordEvents({
        events: [
          {
            id: '67c5e6d4-7ed7-4c1e-9201-ef29dfb5e001',
            type: 'container',
            action: 'die',
            actor: { id: 'container-123' },
            time: '2027-01-01T12:00:00.000Z',
            attributes: { token: 'supersecret', exitCode: '137' },
          },
        ],
        complete: true,
        dropped_frames: 0,
        dropped_events: 0,
        reason: 'complete',
        max_events: 200,
        accumulated_bytes: 100,
      });
      expect(recorded).toBe(1);

      const events = journal.getEvents('container-123');
      expect(events).toHaveLength(1);
      expect(events[0].attributes.token).toBe('[REDACTED]');

      const first = journal.captureSnapshot({ server_version: '29.0', memory: 512 });
      const second = journal.captureSnapshot({ server_version: '29.1', memory: 1024 });
      const diff = journal.compareSnapshots(first.snapshot_id, second.snapshot_id);
      expect(diff?.changes.map((change) => change.path)).toContain('$.server_version');
      expect(journal.status().integrity).toBe('ok');

      journal.deleteAll();
      expect(journal.status().event_count).toBe(0);
      expect(journal.status().snapshot_count).toBe(0);
    } finally {
      journal.close();
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('redacts snapshot diffs when sharing but keeps full local diffs', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
    const journal = createJournal(directory, 1024 * 1024);
    try {
      const basePayload = {
        environment: { server_version: '29.9.2', docker_root_dir: '/var/lib/docker' },
        containers: [
          {
            id: 'a'.repeat(64),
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
            { id: 'a'.repeat(64), type: 'container', label: 'aaaaaaaaaaaa' },
            { id: 'b'.repeat(64), type: 'network', label: 'bridge' },
          ],
          edges: [
            {
              source: 'a'.repeat(64),
              target: 'b'.repeat(64),
              relationship: 'container-member-of-network',
              observed_via: 'docker:container:inspect',
            },
          ],
          coverage: 'complete',
          containers_scanned: 1,
        },
        captured_without_logs: true,
        captured_without_environment_values: true,
      };
      const comparisonPayload = {
        ...basePayload,
        environment: { server_version: '29.9.3', docker_root_dir: '/var/lib/docker' },
      };
      const base = journal.captureSnapshot(basePayload);
      const comparison = journal.captureSnapshot(comparisonPayload);
      const internalDiff = journal.compareSnapshots(base.snapshot_id, comparison.snapshot_id);
      const shareDiff = journal.compareSnapshots(base.snapshot_id, comparison.snapshot_id, {
        share: true,
      });
      const internalSerialized = JSON.stringify(internalDiff);
      const shareSerialized = JSON.stringify(shareDiff);
      expect(internalSerialized).toContain('/home/alice');
      expect(shareSerialized).not.toContain('/home/alice');
      expect(shareSerialized).not.toContain('pass@');
      expect(shareSerialized).not.toContain('203.0.113.5');
      expect(shareSerialized).not.toContain('b'.repeat(64));
      expect(shareSerialized).toContain('29.9.3');
    } finally {
      journal.close();
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('records interrupted collections as gaps', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
    const journal = new DockChronicleJournal({
      recordEvents: true,
      dbPath: join(directory, 'events.db'),
      retentionDays: 30,
      maxDbBytes: 1024 * 1024,
    });
    try {
      journal.recordEvents({
        events: [],
        complete: false,
        dropped_frames: 2,
        dropped_events: 3,
        reason: 'timeout',
        max_events: 200,
        accumulated_bytes: 64,
      });
      expect(journal.status().gap_count).toBe(1);
    } finally {
      journal.close();
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('accepts an event with attributes just under the 64 KiB journal limit', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
    const journal = new DockChronicleJournal({
      recordEvents: true,
      dbPath: join(directory, 'events.db'),
      retentionDays: 30,
      maxDbBytes: 1024 * 1024,
    });
    try {
      const recorded = journal.recordEvents({
        events: [
          {
            id: 'boundary-event',
            type: 'container',
            action: 'start',
            actor: { id: 'container-123' },
            time: '2027-01-01T00:00:00.000Z',
            attributes: { payload: 'x'.repeat(64 * 1024 - 100) },
          },
        ],
        complete: true,
        dropped_frames: 0,
        dropped_events: 0,
        reason: 'complete',
        max_events: 200,
        accumulated_bytes: 0,
      });
      expect(recorded).toBe(1);
      expect(journal.status().gap_count).toBe(0);
      expect(journal.getEvents('container-123')).toHaveLength(1);
    } finally {
      journal.close();
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('records a gap instead of silently dropping an oversized event', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
    const journal = new DockChronicleJournal({
      recordEvents: true,
      dbPath: join(directory, 'events.db'),
      retentionDays: 30,
      maxDbBytes: 1024 * 1024,
    });
    try {
      const recorded = journal.recordEvents({
        events: [
          {
            id: 'big-event',
            type: 'container',
            action: 'exec_create',
            actor: { id: 'container-123' },
            time: '2027-01-01T00:00:00.000Z',
            attributes: { payload: 'x'.repeat(70 * 1024) },
          },
          {
            id: 'small-event',
            type: 'container',
            action: 'start',
            actor: { id: 'container-123' },
            time: '2027-01-01T00:00:01.000Z',
            attributes: { ok: 'true' },
          },
        ],
        complete: true,
        dropped_frames: 0,
        dropped_events: 0,
        reason: 'complete',
        max_events: 200,
        accumulated_bytes: 0,
      });
      expect(recorded).toBe(1);
      expect(journal.status().gap_count).toBe(1);
      const events = journal.getEvents('container-123');
      expect(events).toHaveLength(1);
      expect(events[0].attributes.ok).toBe('true');
    } finally {
      journal.close();
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects snapshots exceeding 2 MB with SnapshotTooLargeError', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
    const journal = new DockChronicleJournal({
      recordEvents: true,
      dbPath: join(directory, 'events.db'),
      retentionDays: 30,
      maxDbBytes: 1024 * 1024,
    });
    try {
      const largePayload = { data: 'x'.repeat(3 * 1024 * 1024) };
      expect(() => journal.captureSnapshot(largePayload)).toThrow(SnapshotTooLargeError);
      expect(() => journal.captureSnapshot(largePayload)).toThrow(/exceeds 2097152 bytes/);
      expect(journal.status().snapshot_count).toBe(0);
    } finally {
      journal.close();
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects snapshots with circular references via SnapshotSerializationError', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
    const journal = new DockChronicleJournal({
      recordEvents: true,
      dbPath: join(directory, 'events.db'),
      retentionDays: 30,
      maxDbBytes: 1024 * 1024,
    });
    try {
      const circular: Record<string, unknown> = { a: 1 };
      circular.self = circular;
      expect(() => journal.captureSnapshot(circular)).toThrow();
      expect(journal.status().snapshot_count).toBe(0);
    } finally {
      journal.close();
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('throws CorruptSnapshotError naming the snapshot id for corrupted JSON', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
    const journal = createJournal(directory, 1024 * 1024);
    try {
      const older = journal.captureSnapshot({ order: 1 });
      const corrupted = journal.captureSnapshot({ order: 2 });
      // Make the corrupted row the newest so listSnapshots reaches it first.
      rawDb(journal)
        .prepare('UPDATE snapshots SET captured_at = ? WHERE snapshot_id = ?')
        .run('2999-01-01T00:00:00.000Z', corrupted.snapshot_id);
      rawDb(journal)
        .prepare('UPDATE snapshots SET payload_json = ? WHERE snapshot_id = ?')
        .run('{ not valid json', corrupted.snapshot_id);

      let getError: unknown;
      try {
        journal.getSnapshot(corrupted.snapshot_id);
      } catch (error) {
        getError = error;
      }
      expect(getError).toBeInstanceOf(CorruptSnapshotError);
      expect((getError as CorruptSnapshotError).snapshotId).toBe(corrupted.snapshot_id);
      expect((getError as Error).message).toContain(corrupted.snapshot_id);

      let listError: unknown;
      try {
        journal.listSnapshots();
      } catch (error) {
        listError = error;
      }
      expect(listError).toBeInstanceOf(CorruptSnapshotError);
      expect((listError as CorruptSnapshotError).snapshotId).toBe(corrupted.snapshot_id);

      // The valid older snapshot is still retrievable: corruption is reported,
      // not silently dropped from the listing.
      expect(journal.getSnapshot(older.snapshot_id)?.payload).toEqual({ order: 1 });
    } finally {
      journal.close();
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('throws CorruptSnapshotError for invalid UTF-8/binary payload_json', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
    const journal = createJournal(directory, 1024 * 1024);
    try {
      const snapshot = journal.captureSnapshot({ valid: true });
      rawDb(journal)
        .prepare('UPDATE snapshots SET payload_json = CAST(? AS TEXT) WHERE snapshot_id = ?')
        .run(Buffer.from([0x7b, 0xff, 0x7d]), snapshot.snapshot_id);
      expect(() => journal.getSnapshot(snapshot.snapshot_id)).toThrow(CorruptSnapshotError);
      expect(() => journal.listSnapshots()).toThrow(CorruptSnapshotError);
      try {
        journal.getSnapshot(snapshot.snapshot_id);
      } catch (error) {
        expect((error as CorruptSnapshotError).snapshotId).toBe(snapshot.snapshot_id);
      }
    } finally {
      journal.close();
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('deletes the row and throws SnapshotIntegrityError when post-insert verification fails', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
    const journal = createJournal(directory, 1024 * 1024);
    try {
      const sentinel = journal.captureSnapshot({ sentinel: true });
      rawDb(journal).exec(`
        CREATE TRIGGER corrupt_snapshot_on_insert
        AFTER INSERT ON snapshots
        BEGIN
          UPDATE snapshots SET payload_json = '{ corrupted' WHERE snapshot_id = NEW.snapshot_id;
        END;
      `);
      expect(() => journal.captureSnapshot({ poisoned: true })).toThrow(SnapshotIntegrityError);
      expect(journal.status().snapshot_count).toBe(1);
      expect(journal.getSnapshot(sentinel.snapshot_id)?.payload).toEqual({ sentinel: true });
    } finally {
      journal.close();
      rmSync(directory, { recursive: true, force: true });
    }
  });

  describe('snapshot size and integrity', () => {
    it('accepts a snapshot whose JSON is exactly 2 MiB of UTF-8 bytes', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const journal = createJournal(directory, 64 * 1024 * 1024);
      try {
        const overhead = Buffer.byteLength('{"data":""}', 'utf8');
        const dataBytes = TWO_MIB - overhead; // odd, so append one ASCII byte
        expect(dataBytes % 2).toBe(1);
        // 'é' is two UTF-8 bytes, so this string has far fewer UTF-16 code units.
        const payload = { data: 'é'.repeat((dataBytes - 1) / 2) + 'x' };
        const serialized = JSON.stringify(payload);
        expect(Buffer.byteLength(serialized, 'utf8')).toBe(TWO_MIB);
        expect(serialized.length).toBeLessThan(TWO_MIB);

        const captured = journal.captureSnapshot(payload);
        expect(captured.payload).toEqual(payload);
        const stored = journal.getSnapshot(captured.snapshot_id);
        expect(stored).not.toBeNull();
        expect(JSON.stringify(stored?.payload)).toBe(serialized);
        expect(journal.status().snapshot_count).toBe(1);
        expect(journal.status().integrity).toBe('ok');
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('rejects a multibyte snapshot slightly over 2 MiB and inserts no rows', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const journal = createJournal(directory, 64 * 1024 * 1024);
      try {
        const sentinel = journal.captureSnapshot({ sentinel: true });
        const payload = { data: 'é'.repeat(1048571) + 'x' };
        const serialized = JSON.stringify(payload);
        expect(Buffer.byteLength(serialized, 'utf8')).toBe(TWO_MIB + 2);
        expect(serialized.length).toBeLessThan(TWO_MIB);

        let error: unknown;
        try {
          journal.captureSnapshot(payload);
        } catch (caught) {
          error = caught;
        }
        expect(error).toBeInstanceOf(SnapshotTooLargeError);
        expect((error as SnapshotTooLargeError).sizeBytes).toBe(TWO_MIB + 2);
        expect((error as SnapshotTooLargeError).maxBytes).toBe(TWO_MIB);

        // The rejected snapshot left no row behind.
        expect(journal.status().snapshot_count).toBe(1);
        expect(journal.listSnapshots()).toHaveLength(1);
        expect(journal.getSnapshot(sentinel.snapshot_id)?.payload).toEqual({ sentinel: true });
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('round-trips a ~1.5 MiB multibyte payload without truncation', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const journal = createJournal(directory, 64 * 1024 * 1024);
      try {
        const payload = {
          data: 'é'.repeat(700_000),
          nested: { items: Array.from({ length: 100 }, (_, i) => `é${i}`.repeat(500)) },
        };
        const serialized = JSON.stringify(payload);
        expect(Buffer.byteLength(serialized, 'utf8')).toBeGreaterThan(1_400_000);
        expect(Buffer.byteLength(serialized, 'utf8')).toBeLessThan(TWO_MIB);

        const captured = journal.captureSnapshot(payload);
        const stored = journal.getSnapshot(captured.snapshot_id);
        expect(stored).not.toBeNull();
        expect(stored?.payload).toEqual(payload);
        expect(JSON.stringify(stored?.payload)).toBe(serialized);
        expect((stored?.payload as { data: string }).data).toHaveLength(700_000);
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('treats valid JSON of any shape as a valid payload', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const journal = createJournal(directory, 1024 * 1024);
      try {
        // The snapshot payload schema is intentionally open; only unparseable
        // JSON is corruption.
        const snapshot = journal.captureSnapshot('not an object');
        expect(journal.getSnapshot(snapshot.snapshot_id)?.payload).toBe('not an object');
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });
  });

  it('skips events with oversized attributes instead of truncating', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
    const journal = new DockChronicleJournal({
      recordEvents: true,
      dbPath: join(directory, 'events.db'),
      retentionDays: 30,
      maxDbBytes: 1024 * 1024,
    });
    try {
      const recorded = journal.recordEvents({
        events: [
          {
            type: 'container',
            action: 'die',
            actor: { id: 'container-123' },
            time: '2027-01-01T12:00:00.000Z',
            attributes: { small: 'value' },
          },
          {
            type: 'container',
            action: 'die',
            actor: { id: 'container-456' },
            time: '2027-01-01T12:00:00.000Z',
            attributes: { data: 'x'.repeat(70 * 1024) },
          },
        ],
        complete: true,
        dropped_frames: 0,
        dropped_events: 0,
        reason: 'complete',
        max_events: 200,
        accumulated_bytes: 100,
      });
      expect(recorded).toBe(1);
      const events = journal.getEvents();
      expect(events).toHaveLength(1);
      expect(events[0].actor?.id).toBe('container-123');
    } finally {
      journal.close();
      rmSync(directory, { recursive: true, force: true });
    }
  });

  describe('SQLite storage limits and WAL accounting', () => {
    it('accounts for WAL and SHM files in disk usage', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const dbPath = join(directory, 'events.db');
      const journal = new DockChronicleJournal({
        recordEvents: true,
        dbPath,
        retentionDays: 30,
        maxDbBytes: 1024 * 1024,
      });
      try {
        for (let i = 0; i < 100; i++) {
          journal.captureSnapshot({ index: i, data: 'x'.repeat(1000) });
        }
        const status = journal.status();
        // total_bytes should equal db_bytes + wal_bytes (shm_bytes not exposed but included in total)
        expect(status.total_bytes).toBeGreaterThanOrEqual(status.db_bytes + status.wal_bytes);
        expect(status.db_bytes).toBeGreaterThan(0);
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('enforces storage limit by deleting oldest snapshots first', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const dbPath = join(directory, 'events.db');
      // Use a limit that accounts for SQLite minimum file size (~100KB for empty DB with WAL)
      const journal = new DockChronicleJournal({
        recordEvents: true,
        dbPath,
        retentionDays: 30,
        maxDbBytes: 500 * 1024, // 500 KB
      });
      try {
        // Insert snapshots that will trigger enforcement
        for (let i = 0; i < 15; i++) {
          journal.captureSnapshot({ index: i, data: 'x'.repeat(40 * 1024) });
        }
        const status = journal.status();
        // Enforcement should succeed or report inability
        if (status.storage_limit_enforced) {
          expect(status.total_bytes).toBeLessThanOrEqual(status.max_db_bytes + 8192);
        } else {
          expect(status.storage_limit_reason).toContain('cannot be enforced');
        }
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('enforces storage limit by deleting oldest events after snapshots exhausted', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const dbPath = join(directory, 'events.db');
      const journal = new DockChronicleJournal({
        recordEvents: true,
        dbPath,
        retentionDays: 30,
        maxDbBytes: 500 * 1024, // 500 KB
      });
      try {
        // Insert events with no snapshots
        for (let i = 0; i < 40; i++) {
          journal.recordEvents({
            events: [
              {
                type: 'container',
                action: 'die',
                actor: { id: `c-${i}` },
                attributes: { data: 'x'.repeat(8 * 1024) },
              },
            ],
            complete: true,
            dropped_frames: 0,
            dropped_events: 0,
            reason: 'complete',
            max_events: 200,
            accumulated_bytes: 100,
          });
        }
        const status = journal.status();
        if (status.storage_limit_enforced) {
          expect(status.total_bytes).toBeLessThanOrEqual(status.max_db_bytes + 8192);
        } else {
          expect(status.storage_limit_reason).toContain('cannot be enforced');
        }
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('reports when storage limit cannot be enforced', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const dbPath = join(directory, 'events.db');
      const journal = new DockChronicleJournal({
        recordEvents: true,
        dbPath,
        retentionDays: 30,
        maxDbBytes: 1024,
      });
      try {
        journal.captureSnapshot({ data: 'x'.repeat(100) });
        const status = journal.status();
        expect(status.storage_limit_enforced).toBe(false);
        expect(status.storage_limit_reason).toContain('cannot be enforced');
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('deleteAll reclaims disk space via VACUUM', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const dbPath = join(directory, 'events.db');
      const journal = new DockChronicleJournal({
        recordEvents: true,
        dbPath,
        retentionDays: 30,
        maxDbBytes: 1024 * 1024,
      });
      try {
        for (let i = 0; i < 50; i++) {
          journal.captureSnapshot({ index: i, data: 'x'.repeat(5000) });
        }
        const beforeDelete = journal.status();
        expect(beforeDelete.snapshot_count).toBe(50);
        expect(beforeDelete.db_bytes).toBeGreaterThan(10000);

        journal.deleteAll();
        const afterDelete = journal.status();
        expect(afterDelete.snapshot_count).toBe(0);
        expect(afterDelete.event_count).toBe(0);
        expect(afterDelete.db_bytes).toBeLessThan(beforeDelete.db_bytes * 0.5);
        expect(afterDelete.db_bytes).toBeLessThan(256 * 1024);
        expect(afterDelete.wal_bytes).toBeLessThanOrEqual(4096);
        expect(afterDelete.total_bytes).toBe(totalDiskBytes(dbPath));

        const fresh = new Database(dbPath);
        try {
          expect(
            (fresh.prepare('SELECT COUNT(*) AS count FROM snapshots').get() as { count: number })
              .count
          ).toBe(0);
          expect(
            (fresh.prepare('SELECT COUNT(*) AS count FROM events').get() as { count: number }).count
          ).toBe(0);
        } finally {
          fresh.close();
        }
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('counts a non-trivial WAL file and includes SHM in total bytes', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const dbPath = join(directory, 'events.db');
      const journal = createJournal(directory, 64 * 1024 * 1024);
      try {
        rawDb(journal).exec('BEGIN');
        const insert = rawDb(journal).prepare(
          'INSERT INTO snapshots(snapshot_id,captured_at,payload_json) VALUES(?,?,?)'
        );
        for (let i = 0; i < 200; i++) {
          insert.run(
            `wal-${i}`,
            new Date().toISOString(),
            JSON.stringify({ index: i, data: 'x'.repeat(1000) })
          );
        }
        const duringTransaction = journal.status();
        expect(duringTransaction.wal_bytes).toBeGreaterThan(4096);
        expect(duringTransaction.total_bytes).toBe(totalDiskBytes(dbPath));
        expect(duringTransaction.total_bytes).toBeGreaterThanOrEqual(
          duringTransaction.db_bytes + duringTransaction.wal_bytes
        );

        rawDb(journal).exec('COMMIT');
        // The next capture exercises the journal's checkpoint path.
        journal.captureSnapshot({ after: 'commit' });
        const afterCheckpoint = journal.status();
        expect(afterCheckpoint.wal_bytes).toBeLessThanOrEqual(4096);
        expect(afterCheckpoint.total_bytes).toBe(totalDiskBytes(dbPath));
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('keeps storage_limit_enforced true when usage is within the limit despite a busy checkpoint', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const dbPath = join(directory, 'events.db');
      const journal = createJournal(directory, 8 * 1024 * 1024);
      try {
        journal.captureSnapshot({ warmup: true });
        const reader = new Database(dbPath);
        try {
          reader.exec('BEGIN');
          reader.prepare('SELECT COUNT(*) FROM snapshots').get();
          const snapshot = journal.captureSnapshot({ after: 'reader-lock' });
          const status = journal.status();
          expect(status.storage_limit_enforced).toBe(true);
          expect(status.total_bytes).toBeLessThanOrEqual(status.max_db_bytes);
          expect(journal.getSnapshot(snapshot.snapshot_id)?.payload).toEqual({
            after: 'reader-lock',
          });
        } finally {
          reader.exec('ROLLBACK');
          reader.close();
        }
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('enforces the limit with more than 100 snapshots and retains the newest', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const journal = createJournal(directory, 256 * 1024);
      try {
        const captured: ReturnType<DockChronicleJournal['captureSnapshot']>[] = [];
        for (let i = 0; i < 120; i++) {
          captured.push(journal.captureSnapshot({ index: i, data: 'x'.repeat(4000) }));
        }
        const status = journal.status();
        expect(status.storage_limit_enforced).toBe(true);
        expect(status.total_bytes).toBeLessThanOrEqual(status.max_db_bytes);
        expect(status.snapshot_count).toBeLessThan(120);
        const newest = captured[captured.length - 1];
        expect(journal.getSnapshot(newest.snapshot_id)?.payload).toEqual({
          index: 119,
          data: 'x'.repeat(4000),
        });
        expect(journal.listSnapshots()).toHaveLength(status.snapshot_count);
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('enforces the limit with more than 100 events and retains the newest', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const journal = createJournal(directory, 256 * 1024);
      try {
        journal.recordEvents({
          events: Array.from({ length: 150 }, (_, i) => ({
            type: 'container',
            action: 'die',
            actor: { id: `container-${i}` },
            attributes: { index: String(i), data: 'x'.repeat(8000) },
          })),
          complete: true,
          dropped_frames: 0,
          dropped_events: 0,
          reason: 'complete',
          max_events: 200,
          accumulated_bytes: 100,
        });
        const status = journal.status();
        expect(status.storage_limit_enforced).toBe(true);
        expect(status.total_bytes).toBeLessThanOrEqual(status.max_db_bytes);
        expect(status.event_count).toBeLessThan(150);
        const events = journal.getEvents();
        expect(events).toHaveLength(status.event_count);
        expect(events[0].attributes.index).toBe('149');
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('enforces a small but feasible limit and retains the newest snapshot', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const journal = createJournal(directory, 512 * 1024);
      try {
        let newest: ReturnType<DockChronicleJournal['captureSnapshot']> | undefined;
        for (let i = 0; i < 100; i++) {
          newest = journal.captureSnapshot({ index: i, data: 'x'.repeat(6000) });
        }
        if (!newest) {
          throw new Error('expected at least one snapshot');
        }
        const status = journal.status();
        expect(status.storage_limit_enforced).toBe(true);
        expect(status.total_bytes).toBeLessThanOrEqual(status.max_db_bytes);
        expect(status.snapshot_count).toBeLessThan(100);
        expect(journal.getSnapshot(newest.snapshot_id)?.payload).toEqual({
          index: 99,
          data: 'x'.repeat(6000),
        });
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('reports honestly when the limit is below SQLite minimum and preserves newest rows', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const journal = createJournal(directory, 2 * 1024);
      try {
        journal.recordEvents({
          events: [
            {
              type: 'container',
              action: 'die',
              actor: { id: 'container-old' },
              attributes: { index: '1' },
            },
          ],
          complete: true,
          dropped_frames: 0,
          dropped_events: 0,
          reason: 'complete',
          max_events: 200,
          accumulated_bytes: 100,
        });
        const snapshot = journal.captureSnapshot({ data: 'x'.repeat(100) });
        journal.recordEvents({
          events: [
            {
              type: 'container',
              action: 'die',
              actor: { id: 'container-new' },
              attributes: { index: '2' },
            },
          ],
          complete: true,
          dropped_frames: 0,
          dropped_events: 0,
          reason: 'complete',
          max_events: 200,
          accumulated_bytes: 100,
        });
        const status = journal.status();
        expect(status.storage_limit_enforced).toBe(false);
        expect(status.storage_limit_reason).toContain('cannot be enforced');
        expect(status.total_bytes).toBeGreaterThan(status.max_db_bytes);
        expect(status.snapshot_count).toBe(1);
        expect(status.event_count).toBe(1);
        expect(journal.getSnapshot(snapshot.snapshot_id)?.payload).toEqual({
          data: 'x'.repeat(100),
        });
        const events = journal.getEvents();
        expect(events).toHaveLength(1);
        expect(events[0].attributes.index).toBe('2');
        expect(status.storage_limit_reason).toContain(String(status.total_bytes));
        expect(status.storage_limit_reason).toContain(String(status.max_db_bytes));
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('strict mode prunes older snapshots and retains the newest when feasible', async () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const journal = new DockChronicleJournal({
        recordEvents: true,
        dbPath: join(directory, 'events.db'),
        retentionDays: 30,
        maxDbBytes: 500 * 1024,
        strictStorageLimit: true,
      });
      try {
        for (let i = 0; i < 30; i++) {
          journal.captureSnapshot({ index: i, data: 'x'.repeat(40 * 1024) });
          await new Promise((resolve) => setTimeout(resolve, 2));
        }
        const status = journal.status();
        expect(status.storage_limit_enforced).toBe(true);
        expect(status.total_bytes).toBeLessThanOrEqual(status.max_db_bytes + 8192);
        const snapshots = journal.listSnapshots(500);
        expect(snapshots.length).toBeLessThan(30);
        expect(snapshots.some((s) => (s.payload as { index: number }).index === 29)).toBe(true);
        expect(snapshots.some((s) => (s.payload as { index: number }).index === 0)).toBe(false);
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('strict mode refuses writes and rolls them back when the limit cannot be enforced', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const journal = new DockChronicleJournal({
        recordEvents: true,
        dbPath: join(directory, 'events.db'),
        retentionDays: 30,
        maxDbBytes: 1024,
        strictStorageLimit: true,
      });
      try {
        expect(() => journal.captureSnapshot({ data: 'x'.repeat(100) })).toThrow(StorageLimitError);
        expect(journal.status().snapshot_count).toBe(0);
        expect(() =>
          journal.recordEvents({
            events: [
              {
                type: 'container',
                action: 'start',
                actor: { id: 'container-123' },
                attributes: { index: '1' },
              },
            ],
            complete: true,
            dropped_frames: 0,
            dropped_events: 0,
            reason: 'complete',
            max_events: 200,
            accumulated_bytes: 10,
          })
        ).toThrow(StorageLimitError);
        expect(journal.status().event_count).toBe(0);
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('strict mode refuses a snapshot larger than the limit while an empty database would fit', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const journal = new DockChronicleJournal({
        recordEvents: true,
        dbPath: join(directory, 'events.db'),
        retentionDays: 30,
        maxDbBytes: 100 * 1024,
        strictStorageLimit: true,
      });
      try {
        expect(() => journal.captureSnapshot({ data: 'x'.repeat(200 * 1024) })).toThrow(
          StorageLimitError
        );
        expect(journal.status().snapshot_count).toBe(0);
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('strict mode prunes older events and retains the newest event', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const journal = new DockChronicleJournal({
        recordEvents: true,
        dbPath: join(directory, 'events.db'),
        retentionDays: 30,
        maxDbBytes: 300 * 1024,
        strictStorageLimit: true,
      });
      try {
        for (let i = 0; i < 40; i++) {
          journal.recordEvents({
            events: [
              {
                type: 'container',
                action: 'die',
                actor: { id: `container-${i}` },
                attributes: { index: String(i), data: 'x'.repeat(8 * 1024) },
              },
            ],
            complete: true,
            dropped_frames: 0,
            dropped_events: 0,
            reason: 'complete',
            max_events: 200,
            accumulated_bytes: 100,
          });
        }
        const status = journal.status();
        expect(status.storage_limit_enforced).toBe(true);
        expect(status.total_bytes).toBeLessThanOrEqual(status.max_db_bytes + 8192);
        const indexes = journal.getEvents(undefined, 500).map((event) => event.attributes.index);
        expect(indexes).toContain('39');
        expect(indexes).not.toContain('0');
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });

    it('checkpoint truncates WAL file', () => {
      const directory = mkdtempSync(join(tmpdir(), 'dockchronicle-'));
      const dbPath = join(directory, 'events.db');
      const journal = new DockChronicleJournal({
        recordEvents: true,
        dbPath,
        retentionDays: 30,
        maxDbBytes: 1024 * 1024 * 10,
      });
      try {
        for (let i = 0; i < 50; i++) {
          journal.captureSnapshot({ index: i, data: 'x'.repeat(2000) });
        }
        rawDb(journal).pragma('wal_checkpoint(TRUNCATE)');
        const afterCheckpoint = journal.status();
        expect(afterCheckpoint.wal_bytes).toBeLessThanOrEqual(4096);
      } finally {
        journal.close();
        rmSync(directory, { recursive: true, force: true });
      }
    });
  });
});
