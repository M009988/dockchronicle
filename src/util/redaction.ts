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
  /(?:password|passwd|pwd|secret|token|bearer|authorization|auth|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?token|client[_-]?secret|passphrase|credential|credentials|session(?:[_-]?id)?|cookie|signature|assertion|mysql(?:\+\w+)?(?:\/\/)|mssql(?:\+\w+)?(?:\/\/)|oracle(?:\+\w+)?(?:\/\/)|amqp(?:\/\/)?|smtp(?:\/\/)?|ftp(?:\/\/)?|database[_-]?url|mongodb(?:\+srv)?(?:\/\/)|postgres(?:ql)?(?::\/\/)|redis(?:\/\/)|npm[_-]?token|github[_-]?token|docker[_-]?auth)\s*[:=]?\s*(?:\/\/|Bearer\s+)?[^\s,;]+/gi;

const PRIVATE_KEY_RE =
  /-----BEGIN (?:[A-Z0-9 ]{0,20} )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]{0,20} )?PRIVATE KEY-----/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const TOKEN_PREFIX_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{35,}\b|AKIA[0-9A-Z]{16}\b|ASIA[0-9A-Z]{16}\b)\b/g;
const URL_USERINFO_RE = /\b([A-Za-z0-9._~-]+):([^@/\s]+)@/g;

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
  'private_key_id',
  'client_secret',
  'client_assertion',
  'client_assertion_signature',
  'auth_token',
  'authorization',
  'bearer',
  'cookie',
  'cookies',
  'credentials',
  'credential',
  'passphrase',
  'session',
  'session_id',
  'sessionid',
  'signature',
  'assertion',
  'database_url',
  'connection_string',
  'conn_str',
  'dsn',
  'db_password',
  'db_pass',
  'sql_pwd',
  'mongodb_uri',
  'postgres_url',
  'redis_url',
  'mysql_pwd',
  'aws_access_key_id',
  'aws_secret_access_key',
  'ssh_key',
  'ssh_private_key',
  'gpg_key',
  'signing_key',
  'encryption_key',
  'tls_key',
  'ssl_key',
  'authorization',
  'jwt',
]);

export function isSecretEnvName(name: string): boolean {
  const normalized = name.toLowerCase();
  return (
    SECRET_ENV_NAMES.has(normalized) ||
    /(?:^|[_-])(password|passwd|pwd|secret|token|credential|credentials|passphrase|session(?:[_-]?id)?|cookie|signature|assertion|auth|private[_-]?key|api[_-]?key|access[_-]?key|key)(?:$|[_-])/.test(
      normalized
    ) ||
    /(?:npm|github|docker|aws|azure|gcp).*token/.test(normalized) ||
    /(?:private|ssh|gpg|signing|encryption)[_-]?key/.test(normalized)
  );
}

export function redactEnvValue(name: string, value: string): string {
  return isSecretEnvName(name) ? '[REDACTED]' : value;
}

export function stripAnsi(value: string): string {
  return value.replace(ANSI_RE, '');
}

export function redactCredentials(value: string): string {
  let redacted = value.replace(PRIVATE_KEY_RE, '[REDACTED PRIVATE KEY]');
  redacted = redacted.replace(JWT_RE, '[REDACTED JWT]');
  redacted = redacted.replace(TOKEN_PREFIX_RE, '[REDACTED TOKEN]');
  redacted = redacted.replace(URL_USERINFO_RE, '$1:[REDACTED]@');
  const jsonRedacted = redacted.replace(
    /"(?:auth|identitytoken|registrytoken|password|passwd|secret|token|access_token|refresh_token|authorization|client_secret|private_key|credentials?|session(?:_id)?|cookie)"\s*:\s*"[^"]*"/gi,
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

const USER_HOME_REPLACEMENTS: Array<[RegExp, string]> = [
  [/(\/home\/)([^/]+)(\/|$)/g, '$1<redacted>$3'],
  [/(\/Users\/)([^/]+)(\/|$)/g, '$1<redacted>$3'],
  [/([A-Za-z]:\\Users\\)([^\\/]+)(\\|$)/g, '$1<redacted>$3'],
  [/(\/run\/user\/)[^/\s]+/g, '$1<redacted>'],
];

const SENSITIVE_SEGMENT_RE = /(^|[\\/])(\.ssh|\.aws|\.kube|\.docker|\.gnupg)(?=[\\/:$]|$)/gi;
const SENSITIVE_CONFIG_RE = /([\\/])\.config[\\/](?:gcloud|gh)([\\/]|$)/gi;
const SENSITIVE_BASENAME_RE =
  /(^|[\\/])(\.(?:npmrc|netrc|pgpass|git-credentials|env(?:\..*)?)|credentials?(\.json)?|id_(?:rsa|dsa|ecdsa|ed25519)|[A-Za-z0-9._-]+\.(?:pem|key|p12|pfx|jks|keystore))(?=[\\/:$]|$)/gi;

export function redactPersonalPath(value: string): string {
  let result = value;
  for (const [pattern, replacement] of USER_HOME_REPLACEMENTS) {
    result = result.replace(pattern, replacement);
  }
  return result;
}

export function redactSensitivePath(value: string): string {
  let result = redactPersonalPath(value);
  result = result.replace(SENSITIVE_CONFIG_RE, '$1<redacted>$2');
  result = result.replace(SENSITIVE_SEGMENT_RE, '$1<redacted>');
  result = result.replace(SENSITIVE_BASENAME_RE, '$1<redacted>');
  return result;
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
