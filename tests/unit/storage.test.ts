import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { DockChronicleJournal } from '../../src/storage/journal.js';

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
});
