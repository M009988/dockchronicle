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
  /(?:password|passwd|pwd|secret|token|bearer|authorization|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?token|client[_-]?secret|mysql[_-]?pwd|aws[_-]?secret[_-]?access[_-]?key|database[_-]?url|mongodb(?:\+srv)?|postgres(?:ql)?(?::\/\/)|redis(?::\/\/))\s*[:=]?\s*(?:\/\/|Bearer\s+)?[^\s,;]+/gi;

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
  return SECRET_ENV_NAMES.has(name.toLowerCase());
}

export function redactEnvValue(name: string, value: string): string {
  return isSecretEnvName(name) ? '[REDACTED]' : value;
}

export function stripAnsi(value: string): string {
  return value.replace(ANSI_RE, '');
}

export function redactCredentials(value: string): string {
  return value.replace(CREDENTIAL_RE, (match) => {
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
  const notice = `\n... [output bounded: ${result.lines} lines, ${result.bytes} bytes; truncated]`;
  return { output: result.content + notice, truncated: true };
}
