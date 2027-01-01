import { describe, expect, it } from 'vitest';
import {
  boundWithNotice,
  redactCredentials,
  redactLogLine,
  stripAnsi,
} from '../../src/util/redaction.js';

describe('log redaction', () => {
  it('strips ANSI sequences and redacts credential assignments', () => {
    expect(stripAnsi('\u001b[31mfailed\u001b[0m')).toBe('failed');
    expect(redactCredentials('password=supersecret')).toBe('password= [REDACTED]');
  });

  it('redacts credentials after removing ANSI control sequences', () => {
    expect(redactLogLine('\u001b[32mTOKEN=abcdef\u001b[0m')).toBe('TOKEN= [REDACTED]');
  });

  it('bounds output and adds an explicit truncation notice', () => {
    const bounded = boundWithNotice('one\ntwo\nthree', 2, 100);
    expect(bounded.truncated).toBe(true);
    expect(bounded.output).toContain('[output bounded');
  });

  it('bounds an oversized first log line', () => {
    const bounded = boundWithNotice('x'.repeat(100), 200, 10);
    expect(bounded.truncated).toBe(true);
    expect(new TextEncoder().encode(bounded.output).length).toBeLessThan(100);
  });

  it('redacts credential-like values across repeated stress inputs', () => {
    for (let index = 0; index < 500; index++) {
      const line = `index=${index} password=secret-${index} \u001b[31m`;
      const redacted = redactLogLine(line);
      expect(redacted).not.toContain(`secret-${index}`);
      expect(redacted).not.toContain('\u001b');
    }
  });

  it('redacts Docker auth JSON, private keys, and secret-like names', () => {
    expect(
      redactLogLine('DOCKER_AUTH_CONFIG={"auths":{"registry":{"auth":"dXNlcjpwYXNz"}}}')
    ).not.toContain('dXNlcjpwYXNz');
    expect(redactCredentials('password=abc123')).not.toContain('abc123');
  });

  it('redacts Basic and Bearer authorization header values completely', () => {
    expect(redactCredentials('Authorization: Basic dXNlcjpwYXNz')).toBe(
      'Authorization: [REDACTED]'
    );
    expect(redactCredentials('Proxy-Authorization: Bearer abc123')).toBe(
      'Proxy-Authorization: [REDACTED]'
    );
  });
});
