import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const readJson = (relativePath: string): unknown =>
  JSON.parse(readFileSync(new URL(relativePath, import.meta.url), 'utf8'));

describe('release metadata consistency', () => {
  it('keeps package.json, package-lock.json, and server.json versions aligned', () => {
    const packageJson = readJson('../../package.json') as {
      version: string;
      files: string[];
      bin: Record<string, string>;
    };
    const server = readJson('../../server.json') as {
      version: string;
      packages?: Array<{ version: string }>;
    };
    const lock = readJson('../../package-lock.json') as {
      packages?: Record<string, { version?: string }>;
    };

    expect(packageJson.version).toBe('0.1.4');
    expect(server.version).toBe(packageJson.version);
    expect(server.packages?.[0]?.version).toBe(packageJson.version);
    expect(lock.packages?.['']?.version).toBe(packageJson.version);
    expect(packageJson.files).toContain('server.json');
    expect(Object.values(packageJson.bin).every((target) => target.endsWith('.js'))).toBe(true);
  });
});
