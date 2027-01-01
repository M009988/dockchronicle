import { describe, expect, it } from 'vitest';
import { loadConfig } from '../../src/config.js';

describe('DockChronicle configuration', () => {
  it('rejects unauthenticated remote TCP Docker hosts', () => {
    expect(() => loadConfig({ DOCKER_HOST: 'tcp://docker.example:2375' })).toThrow(
      'unauthenticated remote Docker endpoint'
    );
  });

  it('allows a local Unix socket', () => {
    const config = loadConfig({ DOCKER_HOST: 'unix:///var/run/docker.sock' });
    expect(config.endpoint.socketPath).toBe('/var/run/docker.sock');
  });

  it('allows an explicitly configured TLS remote endpoint', () => {
    const config = loadConfig({
      DOCKER_HOST: 'tcp://docker.example:2376',
      DOCKER_TLS_VERIFY: '1',
      DOCKER_CERT_PATH: '/certs',
    });
    expect(config.endpoint.host).toBe('docker.example');
    expect(config.endpoint.port).toBe(2376);
    expect(config.endpoint.tls?.ca).toBe('/certs/ca.pem');
  });

  it('defaults stream idle timeouts to five seconds', () => {
    expect(loadConfig({}).streamTimeouts).toEqual({ logMs: 5000, eventsMs: 5000 });
  });

  it('reads configurable stream idle timeouts', () => {
    const config = loadConfig({
      DOCKCHRONICLE_LOG_STREAM_TIMEOUT_MS: '1234',
      DOCKCHRONICLE_EVENT_STREAM_TIMEOUT_MS: '5678',
    });
    expect(config.streamTimeouts).toEqual({ logMs: 1234, eventsMs: 5678 });
  });

  it('rejects non-positive stream idle timeouts', () => {
    expect(() => loadConfig({ DOCKCHRONICLE_LOG_STREAM_TIMEOUT_MS: '0' })).toThrow(
      'positive integer'
    );
    expect(() => loadConfig({ DOCKCHRONICLE_EVENT_STREAM_TIMEOUT_MS: '-1' })).toThrow(
      'positive integer'
    );
  });

  it('rejects invalid numeric bounds and security profiles', () => {
    expect(() => loadConfig({ DOCKCHRONICLE_MAX_LOG_LINES: '0' })).toThrow('positive integer');
    expect(() => loadConfig({ DOCKCHRONICLE_SECURITY_PROFILE: 'permissive' })).toThrow(
      'local-direct or hardened'
    );
  });

  it('clamps configured bounds to supported MCP limits', () => {
    const config = loadConfig({
      DOCKCHRONICLE_MAX_LOG_LINES: '99999',
      DOCKCHRONICLE_MAX_LOG_BYTES: '999999999',
      DOCKCHRONICLE_MAX_EVENT_LINES: '99999',
    });
    expect(config.bounds.maxLogLines).toBe(5000);
    expect(config.bounds.maxLogBytes).toBe(1024 * 1024);
    expect(config.bounds.maxEventLines).toBe(500);
  });

  it('rejects unsupported Docker host schemes', () => {
    expect(() => loadConfig({ DOCKER_HOST: 'http://docker.example:2375' })).toThrow(
      'Unsupported DOCKER_HOST scheme'
    );
  });

  it('requires a filtered proxy for hardened mode', () => {
    expect(() =>
      loadConfig({
        DOCKCHRONICLE_SECURITY_PROFILE: 'hardened',
      })
    ).toThrow('DOCKCHRONICLE_FILTERED_DOCKER_SOCKET');
  });

  it('resolves a hardened proxy socket instead of direct Docker access', () => {
    const config = loadConfig({
      DOCKCHRONICLE_SECURITY_PROFILE: 'hardened',
      DOCKCHRONICLE_FILTERED_DOCKER_SOCKET: '/run/dockchronicle/docker.sock',
    });
    expect(config.endpoint.hardenedProxySocket).toBe('/run/dockchronicle/docker.sock');
  });
});
