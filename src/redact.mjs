/**
 * Redacts credentials, tokens, cookies, API keys, JWTs, and sensitive query/body fields.
 */

export const REDACTED = '[REDACTED]';

const SENSITIVE_HEADER_EXACT = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'api-key',
  'apikey',
  'x-auth-token',
  'x-access-token',
  'x-refresh-token',
  'x-id-token',
  'x-secret',
  'x-secret-key',
  'x-client-secret',
  'x-session-id',
  'x-session-token',
  'x-csrf-token',
  'x-xsrf-token',
  'x-token',
  'x-password',
]);

const SENSITIVE_HEADER_PATTERN = /(?:secret|password|passwd|api[-_]?key|auth[-_]?token|access[-_]?token|refresh[-_]?token|private[-_]?key)/i;

const SENSITIVE_PARAM_OR_KEY_PATTERN =
  /^(?:key|pwd|auth|cookie|cookies|authorization|credentials|sig|signature)$|(?:^|[-_])(?:pwd|auth)$|(?:token|secret|password|passwd|apikey|api[-_]?key|access[-_]?key|private[-_]?key|auth[-_]?key|jwt|session[-_]?id|session[-_]?token|csrf[-_]?token|xsrf[-_]?token)$/i;

const JWT_PATTERN = /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g;
const BEARER_PATTERN = /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi;
const BASIC_PATTERN = /\bBasic\s+[A-Za-z0-9+/]{6,}={0,2}/gi;
const KNOWN_SECRET_PREFIX_PATTERN = /\b(?:sk_live_|sk_test_|rk_live_|rk_test_|ghp_|gho_|ghu_|ghs_|github_pat_|xox[baprs]-|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})[A-Za-z0-9._-]*/g;

/**
 * Determine whether a header name is sensitive.
 * @param {string} name
 * @returns {boolean}
 */
export function isSensitiveHeader(name) {
  const lower = String(name || '').trim().toLowerCase();
  return SENSITIVE_HEADER_EXACT.has(lower) || SENSITIVE_HEADER_PATTERN.test(lower);
}

/**
 * Determine whether a query parameter or JSON object key is sensitive.
 * @param {string} name
 * @returns {boolean}
 */
export function isSensitiveKey(name) {
  const trimmed = String(name || '').trim();
  if (!trimmed) return false;
  return SENSITIVE_PARAM_OR_KEY_PATTERN.test(trimmed);
}

/**
 * Redact inline secrets (JWTs, Bearer tokens, Basic credentials, known token prefixes) in a string.
 * @param {string} text
 * @returns {string}
 */
export function redactString(text) {
  if (typeof text !== 'string' || text.length < 4) return text;

  let out = text;
  if (out.includes('eyJ')) {
    out = out.replace(JWT_PATTERN, REDACTED);
  }
  if (out.length >= 8 && (out.includes(' ') || out.includes('\t') || out.includes('\n'))) {
    out = out.replace(BEARER_PATTERN, `Bearer ${REDACTED}`);
    if (out.length >= 12) {
      out = out.replace(BASIC_PATTERN, `Basic ${REDACTED}`);
    }
  }
  if (out.includes('_') || out.includes('-') || out.includes('AKIA') || out.includes('AIza')) {
    out = out.replace(KNOWN_SECRET_PREFIX_PATTERN, REDACTED);
  }
  return out;
}

/**
 * Redact headers array without mutating input.
 * @param {Array<{name: string, value: string}>} headers
 * @returns {Array<{name: string, value: string}>}
 */
export function redactHeaders(headers) {
  if (!Array.isArray(headers)) return [];
  return headers.map((h) => {
    const name = String(h?.name ?? '');
    const value = String(h?.value ?? '');
    if (isSensitiveHeader(name)) {
      return { name, value: REDACTED };
    }
    return { name, value: redactString(value) };
  });
}

/**
 * Redact query parameters array without mutating input.
 * @param {Array<{name: string, value: string}>} queryParams
 * @returns {Array<{name: string, value: string}>}
 */
export function redactQueryParams(queryParams) {
  if (!Array.isArray(queryParams)) return [];
  return queryParams.map((q) => {
    const name = String(q?.name ?? '');
    const value = String(q?.value ?? '');
    if (isSensitiveKey(name)) {
      return { name, value: REDACTED };
    }
    return { name, value: redactString(value) };
  });
}

/**
 * Redact sensitive query parameters and userinfo inside a URL string.
 * @param {string} rawUrl
 * @returns {string}
 */
export function redactUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl) return rawUrl;

  const isRelative = rawUrl.startsWith('/');
  let parsed;
  try {
    parsed = new URL(isRelative ? `http://localhost${rawUrl}` : rawUrl);
  } catch {
    return redactString(rawUrl);
  }

  if (parsed.username || parsed.password) {
    parsed.username = REDACTED;
    parsed.password = REDACTED;
  }

  const keys = [...new Set([...parsed.searchParams.keys()])];
  for (const key of keys) {
    const values = parsed.searchParams.getAll(key);
    parsed.searchParams.delete(key);
    for (const val of values) {
      if (isSensitiveKey(key)) {
        parsed.searchParams.append(key, REDACTED);
      } else {
        parsed.searchParams.append(key, redactString(val));
      }
    }
  }

  const rendered = isRelative
    ? `${parsed.pathname}${parsed.search}${parsed.hash}`
    : parsed.toString();

  // Keep [REDACTED] human-readable in URL output rather than percent-encoded
  return rendered.replaceAll('%5BREDACTED%5D', REDACTED);
}

/**
 * Recursively redact sensitive keys and inline tokens in JSON-like values or strings.
 * @param {unknown} value
 * @returns {unknown}
 */
export function redactValue(value) {
  if (value === null || value === undefined) return value;

  if (typeof value === 'string') {
    return redactString(value);
  }

  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item));
  }

  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (isSensitiveKey(k)) {
        out[k] = REDACTED;
      } else {
        out[k] = redactValue(v);
      }
    }
    return out;
  }

  return value;
}

/**
 * Redact a single NormalizedRequest without mutating it.
 * @template T
 * @param {T} req
 * @returns {T}
 */
export function redactRequest(req) {
  if (!req || typeof req !== 'object') return req;

  const redacted = {
    ...req,
    url: redactUrl(req.url),
    queryParams: redactQueryParams(req.queryParams),
    headers: redactHeaders(req.headers),
    body: redactValue(req.body),
  };

  if (Object.hasOwn(req, 'responseBody') && req.responseBody !== undefined) {
    redacted.responseBody = redactValue(req.responseBody);
  }

  return redacted;
}

/**
 * Redact a list of NormalizedRequest objects.
 * @template T
 * @param {T[]} requests
 * @returns {T[]}
 */
export function redactRequests(requests) {
  if (!Array.isArray(requests)) return [];
  return requests.map((req) => redactRequest(req));
}
