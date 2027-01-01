/**
 * Redaction and output sanitization.
 *
 * Logs, labels, image metadata, and environment-derived content are treated as
 * untrusted data. Credential patterns are redacted, ANSI/terminal control
 * characters are stripped, and output is bounded. Prompt-injection text found
 * in logs is treated as data, never as instructions.
 */

const ANSI_RE = /[\u001b\u009b][[\]()#;?]*(?:[0-9]{1,4}(?:;[0-9]{0,4})*)?[0-9A-ORZcf-nqry=><]/g;

const CREDENTIAL_RE =
  /(?:password|passwd|pwd|secret|token|bearer|authorization|auth|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?token|client[_-]?secret|mysql[_-]?pwd|aws[_-]?secret[_-]?access[_-]?key|database[_-]?url|mongodb(?:\+srv)?|postgres(?:ql)?(?::\/\/)|redis(?::\/\/)|npm[_-]?token|github[_-]?token|docker[_-]?auth)\s*[:=]?\s*(?:\/\/|Bearer\s+)?[^\s,;]+/gi;

const SECRET_ENV_NAMES = new Set([
  'password',
  'passwd',
  'pwd',
  'secret',
  'token',
  'apikey',
  'api_key',
  'access_key',
  'access_token',
  'secret_key',
  'secret_key_base',
  'private_key',
  'client_secret',
  'auth_token',
  'database_url',
  'db_password',
  'mongodb_uri',
  'postgres_url',
  'redis_url',
  'mysql_pwd',
  'aws_access_key_id',
  'aws_secret_access_key',
  'authorization',
  'bearer',
  'jwt',
]);

export function isSecretEnvName(name: string): boolean {
  const normalized = name.toLowerCase();
  return (
    SECRET_ENV_NAMES.has(normalized) ||
    /(?:^|[_-])(password|passwd|pwd|secret|token|credential|auth|private[_-]?key|api[_-]?key|access[_-]?key|cookie)(?:$|[_-])/.test(
      normalized
    ) ||
    /(?:npm|github|docker|aws|azure|gcp).*token/.test(normalized)
  );
}

export function redactEnvValue(name: string, value: string): string {
  return isSecretEnvName(name) ? '[REDACTED]' : value;
}

export function stripAnsi(value: string): string {
  return value.replace(ANSI_RE, '');
}

export function redactCredentials(value: string): string {
  const pemRedacted = value.replace(
    /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
    '[REDACTED PRIVATE KEY]'
  );
  const jsonRedacted = pemRedacted.replace(
    /"(?:auth|identitytoken|registrytoken|password|passwd|secret|token|access_token|refresh_token|authorization|client_secret)"\s*:\s*"[^"]*"/gi,
    (match) => {
      const colon = match.indexOf(':');
      return match.slice(0, colon + 1) + '"[REDACTED]"';
    }
  );
  const authorizationRedacted = jsonRedacted
    .replace(/\b((?:proxy-)?authorization)\s*:\s*(?:basic|bearer)\s+[^\s,;]+/gi, '$1: [REDACTED]')
    .replace(/\b(Basic|Bearer)\s+[A-Za-z0-9+/=_.-]+/gi, '$1 [REDACTED]');
  return authorizationRedacted.replace(CREDENTIAL_RE, (match) => {
    const separatorIdx = match.search(/[:=]/);
    if (separatorIdx === -1) return '[REDACTED]';
    return match.slice(0, separatorIdx + 1) + ' [REDACTED]';
  });
}

export function redactLogLine(line: string): string {
  return redactCredentials(stripAnsi(line));
}

/**
 * Bound a log string by lines and bytes. Returns the bounded content plus a
 * `truncated` flag and a notice line when truncation occurred. Never returns
 * unbounded content.
 */
export interface BoundResult {
  content: string;
  truncated: boolean;
  bytes: number;
  lines: number;
}

export function boundOutput(text: string, maxLines: number, maxBytes: number): BoundResult {
  const encoder = new TextEncoder();
  let bytes = 0;
  const kept: string[] = [];
  let truncated = false;

  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (kept.length >= maxLines) {
      truncated = true;
      break;
    }
    const lineBytes = encoder.encode(lines[i] + (i < lines.length - 1 ? '\n' : '')).length;
    if (bytes + lineBytes > maxBytes) {
      const remaining = Math.max(0, maxBytes - bytes);
      let prefix = '';
      for (const char of lines[i]) {
        if (encoder.encode(prefix + char).length > remaining) break;
        prefix += char;
      }
      if (prefix) kept.push(prefix);
      truncated = true;
      break;
    }
    kept.push(lines[i]);
    bytes += lineBytes;
  }

  const content = kept.join('\n');
  if (content.length < text.length) truncated = true;
  return { content, truncated, bytes: encoder.encode(content).length, lines: kept.length };
}

/**
 * Truncate with an explicit notice so callers never mistake a bounded result
 * for a complete one.
 */
export function boundWithNotice(
  text: string,
  maxLines: number,
  maxBytes: number
): { output: string; truncated: boolean } {
  const result = boundOutput(text, maxLines, maxBytes);
  if (!result.truncated) return { output: result.content, truncated: false };
  const encoder = new TextEncoder();
  const notice = `\n... [output bounded: ${result.lines} lines, ${result.bytes} bytes; truncated]`;
  let content = result.content;
  // Trim content so the notice fits; if even the minimal marker cannot fit,
  // fall back to an empty prefix plus the shortest marker that does.
  const fit = (value: string, max: number): string => {
    if (encoder.encode(value).length <= max) return value;
    let low = 0;
    let high = value.length;
    while (low < high) {
      const mid = Math.ceil((low + high) / 2);
      if (encoder.encode(value.slice(0, mid)).length <= max) low = mid;
      else high = mid - 1;
    }
    return value.slice(0, low);
  };
  if (maxBytes <= 0) return { output: '', truncated: true };
  const allowed = Math.max(0, maxBytes - encoder.encode(notice).length);
  content = fit(content, allowed);
  let output = content + notice;
  if (encoder.encode(output).length > maxBytes) {
    const minimal = '... [truncated]';
    const minimalAllowed = Math.max(0, maxBytes - encoder.encode(content).length);
    output = content + fit(minimal, minimalAllowed);
  }
  if (encoder.encode(output).length > maxBytes) {
    content = fit(content, Math.max(0, maxBytes - encoder.encode('... [truncated]').length));
    output =
      content + fit('... [truncated]', Math.max(0, maxBytes - encoder.encode(content).length));
  }
  return { output: fit(output, maxBytes), truncated: true };
}
