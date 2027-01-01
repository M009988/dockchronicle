import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { DockerodeEngine } from '../../src/docker/dockerode.js';
import type { ResolvedDockerOptions } from '../../src/config.js';
import type Docker from 'dockerode';

function makeMockStream(
  events: Array<{
    type: 'data' | 'end' | 'error' | 'close';
    payload?: Buffer | string;
    err?: Error;
  }>
): NodeJS.ReadableStream {
  const stream = new EventEmitter();
  setTimeout(() => {
    for (const ev of events) {
      if (ev.type === 'data' && ev.payload) {
        stream.emit('data', ev.payload);
      } else if (ev.type === 'end') {
        stream.emit('end');
      } else if (ev.type === 'error' && ev.err) {
        stream.emit('error', ev.err);
      } else if (ev.type === 'close') {
        stream.emit('close');
      }
    }
  }, 5);
  return stream as unknown as NodeJS.ReadableStream;
}

function makeEventFrame(event: Record<string, unknown>): Buffer {
  return Buffer.from(JSON.stringify(event) + '\n', 'utf-8');
}

function makeOversizedFrame(): Buffer {
  return Buffer.from('x'.repeat(300 * 1024) + '\n', 'utf-8');
}

function setDocker(engine: DockerodeEngine, getEvents: () => Promise<NodeJS.ReadableStream>): void {
  (engine as unknown as { docker: Pick<Docker, 'getEvents'> }).docker = { getEvents };
}

function createOpenReadable(): {
  stream: Readable;
  wasDestroyed: () => boolean;
} {
  let destroyed = false;
  const stream = new Readable({
    read() {
      // Stay open; callers push data explicitly.
    },
  });
  const originalDestroy = stream.destroy.bind(stream);
  stream.destroy = ((error?: Error) => {
    destroyed = true;
    return originalDestroy(error);
  }) as typeof stream.destroy;
  return { stream, wasDestroyed: () => destroyed };
}

beforeEach(() => {
  vi.useRealTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

describe('Docker log stream safety', () => {
  const baseOpts: ResolvedDockerOptions = { socketPath: '/var/run/docker.sock', timeout: 5000 };

  function setContainerLogs(engine: DockerodeEngine, value: Buffer | NodeJS.ReadableStream): void {
    (
      engine as unknown as {
        docker: { getContainer: () => { logs: () => Promise<Buffer | NodeJS.ReadableStream> } };
      }
    ).docker = {
      getContainer: () => ({ logs: () => Promise.resolve(value) }),
    };
  }

  function frame(stream: number, payload: string): Buffer {
    const body = Buffer.from(payload, 'utf-8');
    const header = Buffer.alloc(8);
    header[0] = stream;
    header.writeUInt32BE(body.length, 4);
    return Buffer.concat([header, body]);
  }

  it('redacts credentials and strips ANSI on the Buffer path', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const raw = Buffer.concat([
      frame(1, 'password=supersecret\n'),
      frame(2, '\u001b[31mredacted-token=abc123\u001b[0m\n'),
    ]);
    setContainerLogs(engine, raw);
    const result = await engine.containerLogs('c1', { maxLines: 100, maxBytes: 10000 });
    expect(result.logs).not.toContain('supersecret');
    expect(result.logs).not.toContain('abc123');
    expect(result.logs).not.toContain('\u001b');
    expect(result.truncated).toBe(false);
    expect(result.complete).toBe(true);
    expect(result.bytes).toBe(Buffer.byteLength(result.logs, 'utf8'));
  });

  it('demuxes zero-length multiplexed frames as empty log lines', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const empty = Buffer.alloc(8);
    empty[0] = 1;
    const withText = frame(1, 'hello\n');
    setContainerLogs(engine, Buffer.concat([empty, withText]));
    const result = await engine.containerLogs('c1', { maxLines: 100, maxBytes: 10000 });
    expect(result.logs).toBe('hello\n');
    expect(result.truncated).toBe(false);
  });

  it('never exceeds maxBytes for tiny limits and huge lines', async () => {
    for (const maxBytes of [8, 16, 32, 64]) {
      const engine = new DockerodeEngine(baseOpts);
      const raw = Buffer.from('a'.repeat(10000) + '\n', 'utf-8');
      setContainerLogs(engine, raw);
      const result = await engine.containerLogs('c1', { maxLines: 100, maxBytes });
      expect(Buffer.byteLength(result.logs, 'utf8')).toBeLessThanOrEqual(maxBytes);
      expect(result.truncated).toBe(true);
      expect(result.complete).toBe(false);
    }
  });

  it('resolves promptly with bounded output for a very large single chunk', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const { Readable } = await import('node:stream');
    const chunk = Buffer.alloc(8 * 1024 * 1024, 0x62);
    chunk.write('line one\n');
    const stream = new Readable({
      read() {
        this.push(chunk);
        this.push(null);
      },
    });
    setContainerLogs(engine, stream);

    const result = await engine.containerLogs('c1', { maxLines: 1000, maxBytes: 64 * 1024 });
    expect(result.truncated).toBe(true);
    expect(result.complete).toBe(false);
    expect(result.bytes).toBeLessThanOrEqual(64 * 1024);
    expect(stream.destroyed).toBe(true);
  });

  it('truncates a large ReadableStream chunk immediately and destroys it', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const { Readable } = await import('node:stream');
    const big = Buffer.alloc(2 * 1024 * 1024, 0x61);
    big.write('line one\n');
    let destroyed = false;
    const stream = new Readable({
      read() {
        if (!destroyed) this.push(big);
        this.push(null);
      },
    });
    const originalDestroy = stream.destroy.bind(stream);
    stream.destroy = ((error?: Error) => {
      destroyed = true;
      return originalDestroy(error);
    }) as typeof stream.destroy;
    setContainerLogs(engine, stream);

    const result = await engine.containerLogs('c1', { maxLines: 1000, maxBytes: 64 * 1024 });
    expect(destroyed).toBe(true);
    expect(result.truncated).toBe(true);
    expect(result.complete).toBe(false);
    expect(result.reason).toBe('truncated');
    expect(result.bytes).toBeLessThanOrEqual(64 * 1024);
  });

  it('bounds huge multiplexed Buffer output and keeps bytes within maxBytes', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const lines: Buffer[] = [];
    for (let i = 0; i < 500; i++) lines.push(frame(1, `line ${i} with some padding content\n`));
    const raw = Buffer.concat(lines);
    setContainerLogs(engine, raw);
    const result = await engine.containerLogs('c1', { maxLines: 50, maxBytes: 64 * 1024 });
    expect(result.truncated).toBe(true);
    expect(result.complete).toBe(false);
    expect(result.reason).toBe('truncated');
    expect(result.bytes).toBeLessThanOrEqual(64 * 1024);
    expect(Buffer.byteLength(result.logs, 'utf8')).toBe(result.bytes);
    expect(result.logs).toContain('line 0');
  });

  it('processes a large multiplexed Buffer incrementally with redaction and bounds', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const lines: Buffer[] = [];
    for (let i = 0; i < 30000; i++) {
      const secret = i % 7 === 0 ? 'password=supersecret' : `line ${i} ${'x'.repeat(100)}`;
      lines.push(frame(1, `${secret}\n`));
      if (i % 2 === 0) lines.push(frame(2, `stderr ${i}\u001b[31mred\u001b[0m\n`));
    }
    const raw = Buffer.concat(lines);
    setContainerLogs(engine, raw);
    const result = await engine.containerLogs('c1', { maxLines: 50, maxBytes: 64 * 1024 });
    expect(result.truncated).toBe(true);
    expect(result.complete).toBe(false);
    expect(result.reason).toBe('truncated');
    expect(Buffer.byteLength(result.logs, 'utf8')).toBeLessThanOrEqual(64 * 1024);
    expect(result.logs).not.toContain('supersecret');
    expect(result.logs).not.toContain('\u001b');
    expect(result.logs).toContain('line 1');
  });

  it('bounds multiplexed Buffer output for tiny maxBytes values', async () => {
    for (const maxBytes of [8, 16, 32]) {
      const engine = new DockerodeEngine(baseOpts);
      const raw = Buffer.concat([
        frame(1, 'password=supersecret\n'),
        frame(2, '\u001b[31mvalue=antialias\u001b[0m\n'),
        frame(1, 'tail line\n'),
      ]);
      setContainerLogs(engine, raw);
      const result = await engine.containerLogs('c1', { maxLines: 100, maxBytes });
      expect(Buffer.byteLength(result.logs, 'utf8')).toBeLessThanOrEqual(maxBytes);
      expect(result.truncated).toBe(true);
      expect(result.complete).toBe(false);
      expect(result.logs).not.toContain('supersecret');
      expect(result.logs).not.toContain('\u001b');
    }
  });

  it('demuxes zero-length frames with mixed stdout and stderr', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const empty = Buffer.alloc(8);
    empty[0] = 1;
    const raw = Buffer.concat([
      empty,
      frame(1, 'out\n'),
      empty,
      frame(2, 'err\n'),
      frame(1, 'out2\n'),
    ]);
    setContainerLogs(engine, raw);
    const result = await engine.containerLogs('c1', { maxLines: 100, maxBytes: 10000 });
    expect(result.logs).toBe('out\nerr\nout2\n');
    expect(result.truncated).toBe(false);
    expect(result.complete).toBe(true);
  });

  it('includes an unterminated line on abrupt close without dropping it', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const stream = makeMockStream([
      { type: 'data', payload: Buffer.from('keep me\npassword=supersecret\n', 'utf-8') },
      {
        type: 'data',
        payload: Buffer.from('ansi\u001b[31munterminated\u001b[0m', 'utf-8'),
      },
      { type: 'close' },
    ]);
    setContainerLogs(engine, stream);
    const result = await engine.containerLogs('c1', { maxLines: 100, maxBytes: 10000 });
    expect(result.complete).toBe(false);
    expect(result.reason).toBe('close');
    expect(result.logs).toContain('keep me');
    expect(result.logs).toContain('unterminated');
    expect(result.logs).not.toContain('supersecret');
    expect(result.logs).not.toContain('\u001b');
  });

  it('truncates an over-long unterminated line on abrupt close and bounds output', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const stream = makeMockStream([
      { type: 'data', payload: Buffer.from('a'.repeat(10000), 'utf-8') },
      { type: 'close' },
    ]);
    setContainerLogs(engine, stream);
    const result = await engine.containerLogs('c1', { maxLines: 100, maxBytes: 4096 });
    expect(result.complete).toBe(false);
    expect(result.truncated).toBe(true);
    expect(Buffer.byteLength(result.logs, 'utf8')).toBeLessThanOrEqual(4096);
    expect(['truncated', 'close']).toContain(result.reason);
  });

  it('handles zero-length multiplexed log frames', async () => {
    const frame = (type: number, payload: string) => {
      const body = Buffer.from(payload, 'utf8');
      const header = Buffer.alloc(8);
      header[0] = type;
      header.writeUInt32BE(body.length, 4);
      return Buffer.concat([header, body]);
    };
    const raw = Buffer.concat([
      frame(1, 'first\n'),
      frame(1, ''),
      frame(2, 'second\n'),
      frame(1, ''),
    ]);

    const bufferEngine = new DockerodeEngine(baseOpts);
    setContainerLogs(bufferEngine, raw);
    const fromBuffer = await bufferEngine.containerLogs('c1', {
      maxLines: 100,
      maxBytes: 10000,
    });
    expect(fromBuffer.logs).toBe('first\nsecond\n');
    expect(fromBuffer.truncated).toBe(false);

    const streamEngine = new DockerodeEngine(baseOpts);
    setContainerLogs(streamEngine, Readable.from(raw));
    const fromStream = await streamEngine.containerLogs('c1', {
      maxLines: 100,
      maxBytes: 10000,
    });
    expect(fromStream.logs).toBe('first\nsecond\n');
    expect(fromStream.truncated).toBe(false);
  });

  it('rebuilds UTF-8 characters split across chunks', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const stream = makeMockStream([
      { type: 'data', payload: Buffer.from('caf', 'utf-8') },
      { type: 'data', payload: Buffer.from('é\n', 'utf-8') },
      { type: 'end' },
    ]);
    setContainerLogs(engine, stream);
    const result = await engine.containerLogs('c1', { maxLines: 100, maxBytes: 10000 });
    expect(result.logs).toBe('café\n');
    expect(result.complete).toBe(true);
  });

  it('accepts a web ReadableStream for container logs', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const raw = Buffer.concat([frame(1, 'web out\n'), frame(2, 'web err\n')]);
    const nodeStream = Readable.from(raw);
    setContainerLogs(engine, Readable.toWeb(nodeStream) as unknown as NodeJS.ReadableStream);
    const result = await engine.containerLogs('c1', { maxLines: 100, maxBytes: 10000 });
    expect(result.logs).toBe('web out\nweb err\n');
    expect(result.truncated).toBe(false);
    expect(result.complete).toBe(true);
  });

  it('uses the configured default log stream timeout', async () => {
    vi.useFakeTimers();
    const engine = new DockerodeEngine({ ...baseOpts, logStreamTimeoutMs: 250 });
    const { stream, wasDestroyed } = createOpenReadable();
    setContainerLogs(engine, stream);

    const pending = engine.containerLogs('c1', { maxLines: 100, maxBytes: 10000 });
    await vi.advanceTimersByTimeAsync(0);
    stream.push(frame(1, 'partial\n'));
    stream.resume();
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(250);

    const result = await pending;
    expect(result.reason).toBe('timeout');
    expect(result.logs).toContain('partial');
    expect(wasDestroyed()).toBe(true);
    vi.useRealTimers();
  });

  it('honours a custom log stream timeout', async () => {
    vi.useFakeTimers();
    const engine = new DockerodeEngine(baseOpts);
    const { stream } = createOpenReadable();
    setContainerLogs(engine, stream);

    const pending = engine.containerLogs('c1', {
      maxLines: 100,
      maxBytes: 10000,
      timeoutMs: 250,
    });
    await vi.advanceTimersByTimeAsync(0);
    stream.push(frame(1, 'partial\n'));
    stream.resume();
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(250);

    const result = await pending;
    expect(result.reason).toBe('timeout');
    expect(result.logs).toContain('partial');
    vi.useRealTimers();
  });

  it('resolves on timeout with partial output and destroys the stream', async () => {
    vi.useFakeTimers();
    const engine = new DockerodeEngine(baseOpts);
    const { stream, wasDestroyed } = createOpenReadable();
    setContainerLogs(engine, stream);

    const pending = engine.containerLogs('c1', { maxLines: 100, maxBytes: 10000 });
    await vi.advanceTimersByTimeAsync(0);
    stream.push(frame(1, 'partial line\n'));
    stream.resume();
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(5000);

    const result = await pending;
    expect(result.complete).toBe(false);
    expect(result.reason).toBe('timeout');
    expect(result.logs).toContain('partial line');
    expect(wasDestroyed()).toBe(true);
    vi.useRealTimers();
  });
});

describe('Docker event stream correctness', () => {
  const baseOpts: ResolvedDockerOptions = { socketPath: '/var/run/docker.sock', timeout: 5000 };

  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('preserves valid events when multiple frames arrive in a single batched chunk', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const events = [
      { Type: 'container', Action: 'start', Attributes: {}, time: 1 },
      { Type: 'container', Action: 'stop', Attributes: {}, time: 2 },
      { Type: 'container', Action: 'die', Attributes: { exitCode: '0' }, time: 3 },
    ];
    const batchedChunk = Buffer.concat(events.map((e) => makeEventFrame(e)));

    const stream = makeMockStream([{ type: 'data', payload: batchedChunk }, { type: 'end' }]);
    setDocker(engine, () => Promise.resolve(stream));

    const collection = await engine.recentEvents({ limit: 10 });
    expect(collection.events).toHaveLength(3);
    expect(collection.complete).toBe(true);
    expect(collection.dropped_frames).toBe(0);
    expect(collection.dropped_events).toBe(0);
    expect(collection.reason).toBe('complete');
  });
  it('handles fragmented frames split across multiple chunks', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const eventJson = JSON.stringify({
      Type: 'container',
      Action: 'start',
      Attributes: {},
      time: 1,
    });
    const fullBuffer = Buffer.from(eventJson + '\n', 'utf-8');
    const chunk1 = fullBuffer.subarray(0, Math.floor(fullBuffer.length / 3));
    const chunk2 = fullBuffer.subarray(
      Math.floor(fullBuffer.length / 3),
      Math.floor((2 * fullBuffer.length) / 3)
    );
    const chunk3 = fullBuffer.subarray(Math.floor((2 * fullBuffer.length) / 3));

    const stream = makeMockStream([
      { type: 'data', payload: chunk1 },
      { type: 'data', payload: chunk2 },
      { type: 'data', payload: chunk3 },
      { type: 'end' },
    ]);
    setDocker(engine, () => Promise.resolve(stream));

    const collection = await engine.recentEvents({ limit: 10 });
    expect(collection.events).toHaveLength(1);
    expect(collection.complete).toBe(true);
    expect(collection.dropped_frames).toBe(0);
    expect(collection.dropped_events).toBe(0);
    expect(collection.reason).toBe('complete');
  });

  it('drops oversized frames but preserves other valid frames in the same chunk', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const validEvent = { Type: 'container', Action: 'start', Attributes: {}, time: 1 };
    const validEvent2 = { Type: 'container', Action: 'stop', Attributes: {}, time: 2 };
    const validChunk = makeEventFrame(validEvent);
    const oversizedChunk = makeOversizedFrame();
    const mixedChunk = Buffer.concat([validChunk, oversizedChunk, makeEventFrame(validEvent2)]);

    const stream = makeMockStream([{ type: 'data', payload: mixedChunk }, { type: 'end' }]);
    setDocker(engine, () => Promise.resolve(stream));

    const collection = await engine.recentEvents({ limit: 10 });
    expect(collection.events).toHaveLength(2);
    expect(collection.complete).toBe(true);
    expect(collection.dropped_frames).toBe(1);
    expect(collection.dropped_events).toBe(1);
    expect(collection.reason).toBe('complete');
  });

  it('accepts a journal-acceptable event whose framed JSON exceeds 64 KiB', async () => {
    const engine = new DockerodeEngine(baseOpts);
    // Attributes stay under the journal's 64 KiB limit, but the framed JSON
    // (with id/type/action/time overhead) exceeds the old 64 KiB frame limit.
    const frame = makeEventFrame({
      Type: 'container',
      Action: 'start',
      Attributes: { payload: 'x'.repeat(64 * 1024 - 50) },
      time: 1,
    });
    expect(Buffer.byteLength(frame)).toBeGreaterThan(64 * 1024);
    expect(Buffer.byteLength(frame)).toBeLessThan(128 * 1024);
    const stream = makeMockStream([{ type: 'data', payload: frame }, { type: 'end' }]);
    setDocker(engine, () => Promise.resolve(stream));

    const collection = await engine.recentEvents({ limit: 10 });
    expect(collection.events).toHaveLength(1);
    expect(collection.dropped_frames).toBe(0);
    expect(collection.complete).toBe(true);
  });

  it('drops malformed frames but preserves valid frames', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const validEvent = { Type: 'container', Action: 'start', Attributes: {}, time: 1 };
    const validEvent2 = { Type: 'container', Action: 'stop', Attributes: {}, time: 2 };
    const validChunk = makeEventFrame(validEvent);
    const malformedChunk = Buffer.from('{ not valid json }\n', 'utf-8');
    const mixedChunk = Buffer.concat([validChunk, malformedChunk, makeEventFrame(validEvent2)]);

    const stream = makeMockStream([{ type: 'data', payload: mixedChunk }, { type: 'end' }]);
    setDocker(engine, () => Promise.resolve(stream));

    const collection = await engine.recentEvents({ limit: 10 });
    expect(collection.events).toHaveLength(2);
    expect(collection.complete).toBe(true);
    expect(collection.dropped_frames).toBe(1);
    expect(collection.dropped_events).toBe(1);
    expect(collection.reason).toBe('complete');
  });

  it('reports incomplete collection when stream is interrupted', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const validEvent = { Type: 'container', Action: 'start', Attributes: {}, time: 1 };
    const validChunk = makeEventFrame(validEvent);

    const stream = makeMockStream([{ type: 'data', payload: validChunk }, { type: 'close' }]);
    setDocker(engine, () => Promise.resolve(stream));

    const collection = await engine.recentEvents({ limit: 10, reconnect: false });
    expect(collection.events).toHaveLength(1);
    expect(collection.complete).toBe(false);
    expect(collection.reason).toBe('close');
  });

  it('reports incomplete collection on stream error when reconnecting is disabled', async () => {
    const engine = new DockerodeEngine(baseOpts);

    const stream = makeMockStream([{ type: 'error', err: new Error('stream interrupted') }]);
    setDocker(engine, () => Promise.resolve(stream));

    await expect(engine.recentEvents({ limit: 10, reconnect: false })).rejects.toThrow(
      'Docker event stream interrupted'
    );
  });

  it('respects the event limit and stops collection', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const events = Array.from({ length: 10 }, (_, i) => ({
      Type: 'container',
      Action: 'start',
      Attributes: {},
      time: i,
    }));
    const batchedChunk = Buffer.concat(events.map((e) => makeEventFrame(e)));

    const stream = makeMockStream([{ type: 'data', payload: batchedChunk }, { type: 'end' }]);
    setDocker(engine, () => Promise.resolve(stream));

    const collection = await engine.recentEvents({ limit: 3 });
    expect(collection.events).toHaveLength(3);
    expect(collection.complete).toBe(false);
    expect(collection.reason).toBe('limit');
    expect(collection.max_events).toBe(3);
  });

  it('tracks accumulated bytes across all chunks', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const chunk = (time: number) =>
      makeEventFrame({ Type: 'container', Action: 'start', Attributes: {}, time });

    const stream = makeMockStream([
      { type: 'data', payload: chunk(1) },
      { type: 'data', payload: chunk(2) },
      { type: 'data', payload: chunk(3) },
      { type: 'end' },
    ]);
    setDocker(engine, () => Promise.resolve(stream));

    const collection = await engine.recentEvents({ limit: 10 });
    expect(collection.accumulated_bytes).toBe(chunk(1).length * 3);
    expect(collection.events).toHaveLength(3);
  });

  it('preserves valid events from a single chunk larger than the old 1 MiB limit', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const events = Array.from({ length: 400 }, (_, i) => ({
      Type: 'container',
      Action: 'start',
      Attributes: { i },
      time: i,
    }));
    const batchedChunk = Buffer.concat(events.map((e) => makeEventFrame(e)));

    const stream = makeMockStream([{ type: 'data', payload: batchedChunk }, { type: 'end' }]);
    setDocker(engine, () => Promise.resolve(stream));

    const collection = await engine.recentEvents({ limit: 1000 });
    expect(collection.events).toHaveLength(400);
    expect(collection.complete).toBe(true);
    expect(collection.dropped_frames).toBe(0);
    expect(collection.dropped_events).toBe(0);
    expect(collection.accumulated_bytes).toBe(batchedChunk.length);
  });

  it('handles CRLF and mixed malformed/non-object/oversized frames with exact drops', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const valid1 = makeEventFrame({ Type: 'container', Action: 'start', Attributes: {}, time: 1 });
    const valid2 = makeEventFrame({ Type: 'container', Action: 'stop', Attributes: {}, time: 2 });
    const malformed = Buffer.from('{ bad }\r\n', 'utf-8');
    const nonObject = Buffer.from('null\n', 'utf-8');
    const missing = Buffer.from(JSON.stringify({ Type: 'container' }) + '\n', 'utf-8');
    const oversized = Buffer.from('x'.repeat(300 * 1024) + '\n', 'utf-8');
    const mixed = Buffer.concat([valid1, malformed, nonObject, missing, oversized, valid2]);

    const stream = makeMockStream([{ type: 'data', payload: mixed }, { type: 'end' }]);
    setDocker(engine, () => Promise.resolve(stream));

    const collection = await engine.recentEvents({ limit: 100 });
    expect(collection.events).toHaveLength(2);
    expect(collection.complete).toBe(true);
    expect(collection.dropped_frames).toBe(4);
    expect(collection.dropped_events).toBe(4);
  });

  it('counts a fragmented oversized frame once and preserves later frames', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const valid1 = makeEventFrame({ Type: 'container', Action: 'start', Attributes: {}, time: 1 });
    const oversized = Buffer.from('x'.repeat(300 * 1024) + '\n', 'utf-8');
    const valid2 = makeEventFrame({ Type: 'container', Action: 'stop', Attributes: {}, time: 2 });
    const chunk1 = Buffer.concat([valid1, oversized.subarray(0, 100 * 1024)]);
    const chunk2 = Buffer.concat([oversized.subarray(100 * 1024), valid2]);

    const stream = makeMockStream([
      { type: 'data', payload: chunk1 },
      { type: 'data', payload: chunk2 },
      { type: 'end' },
    ]);
    setDocker(engine, () => Promise.resolve(stream));

    const collection = await engine.recentEvents({ limit: 100 });
    expect(collection.events).toHaveLength(2);
    expect(collection.dropped_frames).toBe(1);
    expect(collection.dropped_events).toBe(1);
  });

  it('drops a huge single line and preserves the following valid frame', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const valid = makeEventFrame({ Type: 'container', Action: 'start', Attributes: {}, time: 1 });
    const huge = Buffer.from('x'.repeat(5 * 1024 * 1024) + '\n', 'utf-8');
    const stream = makeMockStream([
      { type: 'data', payload: huge.subarray(0, 1024 * 1024) },
      { type: 'data', payload: huge.subarray(1024 * 1024, 2 * 1024 * 1024) },
      { type: 'data', payload: huge.subarray(2 * 1024 * 1024, 3 * 1024 * 1024) },
      { type: 'data', payload: huge.subarray(3 * 1024 * 1024) },
      { type: 'data', payload: valid },
      { type: 'end' },
    ]);
    setDocker(engine, () => Promise.resolve(stream));

    const collection = await engine.recentEvents({ limit: 100 });
    expect(collection.events).toHaveLength(1);
    expect(collection.dropped_frames).toBe(1);
    expect(collection.dropped_events).toBe(1);
  });

  it('includes a valid unterminated frame and drops an invalid one on abrupt close', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const validJson = JSON.stringify({
      Type: 'container',
      Action: 'start',
      Attributes: {},
      time: 1,
    });
    const stream = makeMockStream([
      { type: 'data', payload: Buffer.from(validJson + '\n', 'utf-8') },
      { type: 'data', payload: Buffer.from('not json') },
      { type: 'close' },
    ]);
    setDocker(engine, () => Promise.resolve(stream));

    const collection = await engine.recentEvents({ limit: 100, reconnect: false });
    expect(collection.events).toHaveLength(1);
    expect(collection.complete).toBe(false);
    expect(collection.reason).toBe('close');
    expect(collection.dropped_frames).toBe(1);
  });

  it('clamps non-positive limits to one', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const events = Array.from({ length: 5 }, (_, i) => ({
      Type: 'container',
      Action: 'start',
      Attributes: {},
      time: i,
    }));
    const batchedChunk = Buffer.concat(events.map((e) => makeEventFrame(e)));
    const stream = makeMockStream([{ type: 'data', payload: batchedChunk }, { type: 'end' }]);
    setDocker(engine, () => Promise.resolve(stream));

    for (const limit of [0, -3]) {
      const stream2 = makeMockStream([{ type: 'data', payload: batchedChunk }, { type: 'end' }]);
      setDocker(engine, () => Promise.resolve(stream2));
      const collection = await engine.recentEvents({ limit });
      expect(collection.events).toHaveLength(1);
      expect(collection.max_events).toBe(1);
    }
  });

  it('resolves on event timeout, retains the event, and destroys the stream', async () => {
    vi.useFakeTimers();
    const engine = new DockerodeEngine(baseOpts);
    const { stream, wasDestroyed } = createOpenReadable();
    setDocker(engine, () => Promise.resolve(stream));

    const pending = engine.recentEvents({ limit: 10 });
    await vi.advanceTimersByTimeAsync(0);
    stream.push(makeEventFrame({ Type: 'container', Action: 'start', Attributes: {}, time: 1 }));
    stream.resume();
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(5000);

    const collection = await pending;
    expect(collection.events).toHaveLength(1);
    expect(collection.complete).toBe(false);
    expect(collection.reason).toBe('timeout');
    expect(wasDestroyed()).toBe(true);
    vi.useRealTimers();
  });

  it('uses the configured default event stream timeout', async () => {
    vi.useFakeTimers();
    const engine = new DockerodeEngine({ ...baseOpts, eventStreamTimeoutMs: 250 });
    const { stream, wasDestroyed } = createOpenReadable();
    setDocker(engine, () => Promise.resolve(stream));

    const pending = engine.recentEvents({ limit: 10 });
    await vi.advanceTimersByTimeAsync(0);
    stream.push(makeEventFrame({ Type: 'container', Action: 'start', Attributes: {}, time: 1 }));
    stream.resume();
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(250);

    const collection = await pending;
    expect(collection.reason).toBe('timeout');
    expect(collection.events).toHaveLength(1);
    expect(wasDestroyed()).toBe(true);
    vi.useRealTimers();
  });

  it('honours a custom event stream timeout', async () => {
    vi.useFakeTimers();
    const engine = new DockerodeEngine(baseOpts);
    const { stream, wasDestroyed } = createOpenReadable();
    setDocker(engine, () => Promise.resolve(stream));

    const pending = engine.recentEvents({ limit: 10, timeoutMs: 250 });
    await vi.advanceTimersByTimeAsync(0);
    stream.push(makeEventFrame({ Type: 'container', Action: 'start', Attributes: {}, time: 1 }));
    stream.resume();
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(250);

    const collection = await pending;
    expect(collection.reason).toBe('timeout');
    expect(collection.events).toHaveLength(1);
    expect(wasDestroyed()).toBe(true);
    vi.useRealTimers();
  });

  it('resets the event timeout on each data chunk (idle timeout)', async () => {
    vi.useFakeTimers();
    const engine = new DockerodeEngine(baseOpts);
    const { stream, wasDestroyed } = createOpenReadable();
    setDocker(engine, () => Promise.resolve(stream));

    let settled = false;
    const pending = engine.recentEvents({ limit: 10 }).then(
      (collection) => {
        settled = true;
        return collection;
      },
      (error: unknown) => {
        settled = true;
        throw error;
      }
    );

    await vi.advanceTimersByTimeAsync(0);
    stream.push(makeEventFrame({ Type: 'container', Action: 'start', Attributes: {}, time: 1 }));
    stream.resume();
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(4000);
    expect(settled).toBe(false);

    stream.push(makeEventFrame({ Type: 'container', Action: 'stop', Attributes: {}, time: 2 }));
    stream.resume();
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(4000);
    expect(settled).toBe(false);

    await vi.advanceTimersByTimeAsync(1000);
    const collection = await pending;
    expect(collection.events).toHaveLength(2);
    expect(collection.reason).toBe('timeout');
    expect(wasDestroyed()).toBe(true);
    vi.useRealTimers();
  });

  it('reconnects after a stream close and dedupes replayed events', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const firstEvent = { Type: 'container', Action: 'start', Attributes: { id: 'a' }, time: 1 };
    const secondEvent = { Type: 'container', Action: 'stop', Attributes: { id: 'b' }, time: 2 };
    const streams: Array<() => NodeJS.ReadableStream> = [
      () =>
        makeMockStream([{ type: 'data', payload: makeEventFrame(firstEvent) }, { type: 'close' }]),
      () =>
        makeMockStream([
          { type: 'data', payload: makeEventFrame(firstEvent) },
          { type: 'data', payload: makeEventFrame(secondEvent) },
          { type: 'end' },
        ]),
    ];
    const calls: Array<{ since?: number; until?: number }> = [];
    let call = 0;
    (
      engine as unknown as {
        docker: {
          getEvents: (options: {
            since?: number;
            until?: number;
          }) => Promise<NodeJS.ReadableStream>;
        };
      }
    ).docker = {
      getEvents: async (options) => {
        calls.push(options);
        const stream = streams[Math.min(call, streams.length - 1)]();
        call += 1;
        return stream;
      },
    };

    const collection = await engine.recentEvents({
      limit: 10,
      baseReconnectDelayMs: 1,
      maxReconnectDelayMs: 5,
    });

    expect(collection.events.map((event) => event.action)).toEqual(['start', 'stop']);
    expect(collection.complete).toBe(true);
    expect(collection.reason).toBe('complete');
    expect(collection.reconnect_attempts).toBe(1);
    expect(calls).toHaveLength(2);
    expect(calls[0]?.since).toBeUndefined();
    // The replay overlap starts one second before the last accepted event.
    expect(calls[1]?.since).toBe(0);
  });

  it('reconnects after a stream error and retains partial events', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const firstEvent = { Type: 'container', Action: 'start', Attributes: { id: 'a' }, time: 1 };
    const secondEvent = { Type: 'container', Action: 'stop', Attributes: { id: 'b' }, time: 2 };
    const streams: Array<() => NodeJS.ReadableStream> = [
      () =>
        makeMockStream([
          { type: 'data', payload: makeEventFrame(firstEvent) },
          { type: 'error', err: new Error('socket closed') },
        ]),
      () =>
        makeMockStream([{ type: 'data', payload: makeEventFrame(secondEvent) }, { type: 'end' }]),
    ];
    let call = 0;
    (
      engine as unknown as {
        docker: {
          getEvents: (options: unknown) => Promise<NodeJS.ReadableStream>;
        };
      }
    ).docker = {
      getEvents: async () => {
        const stream = streams[Math.min(call, streams.length - 1)]();
        call += 1;
        return stream;
      },
    };

    const collection = await engine.recentEvents({
      limit: 10,
      baseReconnectDelayMs: 1,
      maxReconnectDelayMs: 5,
    });

    expect(collection.events.map((event) => event.action)).toEqual(['start', 'stop']);
    expect(collection.complete).toBe(true);
    expect(collection.reason).toBe('complete');
    expect(collection.reconnect_attempts).toBe(1);
  });

  it('resolves with reconnect_exhausted and partial events when reconnects run out', async () => {
    const engine = new DockerodeEngine(baseOpts);
    const firstEvent = { Type: 'container', Action: 'start', Attributes: { id: 'a' }, time: 1 };
    const streams: Array<() => NodeJS.ReadableStream> = [
      () =>
        makeMockStream([{ type: 'data', payload: makeEventFrame(firstEvent) }, { type: 'close' }]),
      () => makeMockStream([{ type: 'close' }]),
      () => makeMockStream([{ type: 'close' }]),
      () => makeMockStream([{ type: 'close' }]),
    ];
    const calls: unknown[] = [];
    let call = 0;
    (
      engine as unknown as {
        docker: { getEvents: (options: unknown) => Promise<NodeJS.ReadableStream> };
      }
    ).docker = {
      getEvents: async (options) => {
        calls.push(options);
        const stream = streams[Math.min(call, streams.length - 1)]();
        call += 1;
        return stream;
      },
    };

    const collection = await engine.recentEvents({
      limit: 10,
      maxReconnectAttempts: 3,
      baseReconnectDelayMs: 1,
      maxReconnectDelayMs: 5,
    });

    expect(collection.events).toHaveLength(1);
    expect(collection.complete).toBe(false);
    expect(collection.reason).toBe('reconnect_exhausted');
    expect(collection.reconnect_attempts).toBe(3);
    expect(calls).toHaveLength(4);
  });

  it('backs off exponentially between reconnect attempts', async () => {
    vi.useFakeTimers();
    const engine = new DockerodeEngine(baseOpts);
    const starts: number[] = [];
    const streams: Array<() => NodeJS.ReadableStream> = [
      () => makeMockStream([{ type: 'close' }]),
      () => makeMockStream([{ type: 'close' }]),
      () => makeMockStream([{ type: 'end' }]),
    ];
    let call = 0;
    (
      engine as unknown as {
        docker: { getEvents: (options: unknown) => Promise<NodeJS.ReadableStream> };
      }
    ).docker = {
      getEvents: async () => {
        starts.push(Date.now());
        const stream = streams[Math.min(call, streams.length - 1)]();
        call += 1;
        return stream;
      },
    };

    const pending = engine.recentEvents({
      limit: 10,
      baseReconnectDelayMs: 500,
      maxReconnectDelayMs: 1000,
      maxReconnectAttempts: 3,
    });

    await vi.advanceTimersByTimeAsync(500);
    expect(starts).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(50);
    expect(starts).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(900);
    expect(starts).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(200);
    expect(starts).toHaveLength(3);

    await vi.advanceTimersByTimeAsync(50);
    const collection = await pending;
    expect(collection.reason).toBe('complete');
    expect(starts[1] - starts[0]).toBeGreaterThanOrEqual(500);
    expect(starts[1] - starts[0]).toBeLessThan(600);
    expect(starts[2] - starts[1]).toBeGreaterThanOrEqual(1000);
    expect(starts[2] - starts[1]).toBeLessThan(1100);
    vi.useRealTimers();
  });

  it('retries when opening the event stream fails', async () => {
    const engine = new DockerodeEngine(baseOpts);
    let call = 0;
    const second = makeMockStream([
      {
        type: 'data',
        payload: makeEventFrame({ Type: 'container', Action: 'start', Attributes: {}, time: 1 }),
      },
      { type: 'end' },
    ]);
    (
      engine as unknown as {
        docker: { getEvents: (options: unknown) => Promise<NodeJS.ReadableStream> };
      }
    ).docker = {
      getEvents: async () => {
        call += 1;
        if (call === 1) throw new Error('connect ECONNREFUSED');
        return second;
      },
    };

    const collection = await engine.recentEvents({
      limit: 10,
      baseReconnectDelayMs: 1,
      maxReconnectDelayMs: 5,
    });

    expect(collection.events).toHaveLength(1);
    expect(collection.complete).toBe(true);
    expect(collection.reconnect_attempts).toBe(1);
    expect(call).toBe(2);
  });
});
