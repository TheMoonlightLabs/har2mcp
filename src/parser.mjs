/**
 * Parses HAR 1.2 JSON and cURL command strings into a normalized request list.
 */

/**
 * @typedef {Object} NameValue
 * @property {string} name
 * @property {string} value
 */

/**
 * @typedef {Object} NormalizedRequest
 * @property {string} method
 * @property {string} url
 * @property {string} baseUrl
 * @property {string} path
 * @property {NameValue[]} queryParams
 * @property {NameValue[]} headers
 * @property {unknown} body
 * @property {'none'|'json'|'form'|'text'} bodyType
 * @property {string|null} contentType
 * @property {number|null} [responseStatus]
 * @property {string|null} [responseContentType]
 * @property {unknown} [responseBody]
 */

/**
 * Parse a URL string safely, returning origin, pathname, clean url without query if desired, and searchParams.
 * @param {string} rawUrl
 */
function parseUrlParts(rawUrl) {
  let candidate = String(rawUrl || '').trim();
  if (!candidate) {
    throw new Error('Request URL is empty');
  }

  let hasExplicitOrigin = true;
  if (candidate.startsWith('/')) {
    hasExplicitOrigin = false;
    candidate = `http://localhost${candidate}`;
  } else if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  const parsed = new URL(candidate);
  const baseUrl = hasExplicitOrigin ? parsed.origin : '';
  const path = parsed.pathname || '/';
  const queryParams = [];
  for (const [name, value] of parsed.searchParams.entries()) {
    queryParams.push({ name, value });
  }

  return {
    url: hasExplicitOrigin ? parsed.toString() : `${path}${parsed.search}`,
    baseUrl,
    path,
    queryParams,
  };
}

/**
 * Find header value case-insensitively.
 * @param {NameValue[]} headers
 * @param {string} targetName
 * @returns {string|null}
 */
function getHeaderValue(headers, targetName) {
  const lower = targetName.toLowerCase();
  for (const h of headers) {
    if (h.name.toLowerCase() === lower) {
      return h.value;
    }
  }
  return null;
}

/**
 * Parse a raw body string into structured JSON or text.
 * @param {string|null|undefined} rawText
 * @param {string|null} contentType
 * @param {boolean} [forceJson]
 * @returns {{ body: unknown, bodyType: 'none'|'json'|'form'|'text' }}
 */
function parseBodyContent(rawText, contentType, forceJson = false) {
  if (rawText === undefined || rawText === null || rawText === '') {
    return { body: null, bodyType: 'none' };
  }

  const text = String(rawText);
  const trimmed = text.trim();
  const ct = (contentType || '').toLowerCase();

  const looksLikeJson =
    forceJson ||
    ct.includes('json') ||
    trimmed.startsWith('{') ||
    trimmed.startsWith('[');

  if (looksLikeJson) {
    try {
      const parsed = JSON.parse(trimmed);
      return { body: parsed, bodyType: 'json' };
    } catch {
      if (forceJson) {
        return { body: text, bodyType: 'text' };
      }
    }
  }

  if (ct.includes('application/x-www-form-urlencoded')) {
    const params = new URLSearchParams(text);
    const obj = {};
    for (const [k, v] of params.entries()) {
      if (Object.hasOwn(obj, k)) {
        obj[k] = Array.isArray(obj[k]) ? [...obj[k], v] : [obj[k], v];
      } else {
        obj[k] = v;
      }
    }
    return { body: obj, bodyType: 'form' };
  }

  return { body: text, bodyType: 'text' };
}

/**
 * Merge two query parameter lists without dropping distinct values, deduplicating identical name+value pairs.
 * @param {NameValue[]} fromUrl
 * @param {NameValue[]} fromMeta
 * @returns {NameValue[]}
 */
function mergeQueryParams(fromUrl, fromMeta) {
  const result = [];
  const seen = new Set();
  for (const item of [...fromUrl, ...fromMeta]) {
    const name = String(item?.name ?? '');
    const value = String(item?.value ?? '');
    if (!name) continue;
    const key = `${name}\0${value}`;
    if (!seen.has(key)) {
      seen.add(key);
      result.push({ name, value });
    }
  }
  return result;
}

/**
 * Parse a HAR 1.2 JSON string or object into normalized requests.
 * @param {string|Record<string, any>} input
 * @returns {NormalizedRequest[]}
 */
export function parseHar(input) {
  let data = input;
  if (typeof input === 'string') {
    try {
      data = JSON.parse(input);
    } catch (err) {
      throw new Error(`Invalid HAR JSON: ${err.message}`);
    }
  }

  if (!data || typeof data !== 'object' || !data.log || !Array.isArray(data.log.entries)) {
    throw new Error('Invalid HAR 1.2 structure: expected { log: { entries: [...] } }');
  }

  const results = [];

  for (const entry of data.log.entries) {
    if (!entry || !entry.request) continue;
    const req = entry.request;
    const method = String(req.method || 'GET').toUpperCase();
    const urlParts = parseUrlParts(req.url);

    const headers = Array.isArray(req.headers)
      ? req.headers
          .filter((h) => h && h.name)
          .map((h) => ({ name: String(h.name), value: String(h.value ?? '') }))
      : [];

    const metaQuery = Array.isArray(req.queryString)
      ? req.queryString
          .filter((q) => q && q.name)
          .map((q) => ({ name: String(q.name), value: String(q.value ?? '') }))
      : [];

    const queryParams = mergeQueryParams(urlParts.queryParams, metaQuery);

    const postData = req.postData || null;
    const contentType =
      (postData && postData.mimeType ? String(postData.mimeType) : null) ||
      getHeaderValue(headers, 'content-type');

    let body = null;
    let bodyType = 'none';

    if (postData) {
      if (typeof postData.text === 'string' && postData.text.length > 0) {
        ({ body, bodyType } = parseBodyContent(postData.text, contentType));
      } else if (Array.isArray(postData.params) && postData.params.length > 0) {
        const obj = {};
        for (const p of postData.params) {
          if (!p || !p.name) continue;
          const k = String(p.name);
          const v = String(p.value ?? '');
          if (Object.hasOwn(obj, k)) {
            obj[k] = Array.isArray(obj[k]) ? [...obj[k], v] : [obj[k], v];
          } else {
            obj[k] = v;
          }
        }
        body = obj;
        bodyType = 'form';
      }
    }

    let responseStatus = null;
    let responseContentType = null;
    let responseBody = null;
    if (entry.response && typeof entry.response === 'object') {
      if (typeof entry.response.status === 'number' && entry.response.status > 0) {
        responseStatus = entry.response.status;
      }
      const resContent = entry.response.content;
      if (resContent && typeof resContent === 'object') {
        responseContentType = resContent.mimeType ? String(resContent.mimeType) : null;
        if (typeof resContent.text === 'string' && resContent.text.trim()) {
          const parsedRes = parseBodyContent(resContent.text, responseContentType);
          if (parsedRes.bodyType === 'json') {
            responseBody = parsedRes.body;
          }
        }
      }
    }

    results.push({
      method,
      url: urlParts.url,
      baseUrl: urlParts.baseUrl,
      path: urlParts.path,
      queryParams,
      headers,
      body,
      bodyType,
      contentType,
      responseStatus,
      responseContentType,
      responseBody,
    });
  }

  return results;
}

/**
 * Split multi-command cURL input into individual command strings,
 * preserving backslash line continuations and quoted newlines.
 * @param {string} input
 * @returns {string[]}
 */
function splitCurlCommands(input) {
  // Collapse line continuations outside single quotes? Safest is character-by-character scan.
  const commands = [];
  let current = '';
  let inSingle = false;
  let inDouble = false;
  let inAnsiSingle = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1];

    if (inSingle) {
      current += ch;
      if (ch === "'") inSingle = false;
      continue;
    }

    if (inAnsiSingle) {
      current += ch;
      if (ch === '\\' && next !== undefined) {
        current += next;
        i++;
      } else if (ch === "'") {
        inAnsiSingle = false;
      }
      continue;
    }

    if (inDouble) {
      current += ch;
      if (ch === '\\' && next !== undefined) {
        current += next;
        i++;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }

    // Outside quotes
    if (ch === '\\' && (next === '\n' || (next === '\r' && input[i + 2] === '\n'))) {
      // Line continuation
      current += ' ';
      i += next === '\r' ? 2 : 1;
      continue;
    }

    if (ch === '$' && next === "'") {
      inAnsiSingle = true;
      current += "$'";
      i++;
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      current += ch;
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      current += ch;
      continue;
    }

    if (ch === '\n' || ch === '\r' || ch === ';') {
      const trimmed = current.trim();
      if (trimmed) {
        commands.push(trimmed);
      }
      current = '';
      continue;
    }

    current += ch;
  }

  const tail = current.trim();
  if (tail) {
    commands.push(tail);
  }

  return commands;
}

/**
 * Tokenize a single shell command into argument strings.
 * @param {string} cmd
 * @returns {string[]}
 */
function tokenizeShellArgs(cmd) {
  const tokens = [];
  let current = '';
  let hasToken = false;
  let inSingle = false;
  let inDouble = false;
  let inAnsiSingle = false;

  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    const next = cmd[i + 1];

    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      hasToken = true;
      continue;
    }

    if (inAnsiSingle) {
      if (ch === '\\' && next !== undefined) {
        const escapes = { n: '\n', r: '\r', t: '\t', '\\': '\\', "'": "'", '"': '"' };
        current += escapes[next] ?? next;
        i++;
      } else if (ch === "'") {
        inAnsiSingle = false;
      } else {
        current += ch;
      }
      hasToken = true;
      continue;
    }

    if (inDouble) {
      if (ch === '\\' && next !== undefined && ('"\\$`\n'.includes(next))) {
        if (next !== '\n') current += next;
        i++;
      } else if (ch === '"') {
        inDouble = false;
      } else {
        current += ch;
      }
      hasToken = true;
      continue;
    }

    // Outside quotes
    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(current);
        current = '';
        hasToken = false;
      }
      continue;
    }

    if (ch === '$' && next === "'") {
      inAnsiSingle = true;
      hasToken = true;
      i++;
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      hasToken = true;
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      hasToken = true;
      continue;
    }

    if (ch === '\\' && next !== undefined) {
      current += next;
      hasToken = true;
      i++;
      continue;
    }

    current += ch;
    hasToken = true;
  }

  if (hasToken) {
    tokens.push(current);
  }

  return tokens;
}

const CURL_FLAGS_WITH_VALUE = new Set([
  '-X', '--request',
  '-H', '--header',
  '-d', '--data', '--data-raw', '--data-binary', '--data-ascii', '--data-urlencode',
  '--json',
  '-b', '--cookie',
  '-u', '--user',
  '-A', '--user-agent',
  '-e', '--referer',
  '--url',
  '-F', '--form', '--form-string',
  '-T', '--upload-file',
  '-o', '--output',
  '-w', '--write-out',
  '-m', '--max-time',
  '--connect-timeout',
  '-x', '--proxy',
  '-U', '--proxy-user',
  '--cacert', '--cert', '--key', '-E',
  '--resolve', '--interface', '--retry',
  '-c', '--cookie-jar',
  '-D', '--dump-header',
]);

/**
 * Parse a single tokenized curl command into a NormalizedRequest.
 * @param {string[]} tokens
 * @returns {NormalizedRequest}
 */
function parseSingleCurlTokens(tokens) {
  let idx = 0;
  // Strip optional leading "$ " prompt
  if (tokens[idx] === '$') idx++;
  if (tokens[idx] && /(?:^|\/)curl(?:\.exe)?$/i.test(tokens[idx])) {
    idx++;
  }

  let explicitMethod = null;
  let forceGet = false;
  let isJsonFlag = false;
  let url = null;
  const headers = [];
  const dataParts = [];

  for (; idx < tokens.length; idx++) {
    let tok = tokens[idx];

    // Handle --flag=value
    let eqValue = null;
    if (tok.startsWith('--') && tok.includes('=')) {
      const eqPos = tok.indexOf('=');
      eqValue = tok.slice(eqPos + 1);
      tok = tok.slice(0, eqPos);
    }

    // Handle attached short option like -XPOST or -H"..."
    if (/^-[XHdbuAe](.+)$/.test(tok) && !tok.startsWith('--')) {
      const shortFlag = tok.slice(0, 2);
      eqValue = tok.slice(2);
      tok = shortFlag;
    }

    const consumeValue = () => {
      if (eqValue !== null) return eqValue;
      if (idx + 1 < tokens.length) {
        idx++;
        return tokens[idx];
      }
      return '';
    };

    if (tok === '-X' || tok === '--request') {
      explicitMethod = consumeValue().toUpperCase();
    } else if (tok === '-H' || tok === '--header') {
      const rawHeader = consumeValue();
      const colonIdx = rawHeader.indexOf(':');
      if (colonIdx > 0) {
        headers.push({
          name: rawHeader.slice(0, colonIdx).trim(),
          value: rawHeader.slice(colonIdx + 1).trim(),
        });
      }
    } else if (tok === '-b' || tok === '--cookie') {
      const cookieVal = consumeValue();
      if (cookieVal) {
        headers.push({ name: 'Cookie', value: cookieVal });
      }
    } else if (tok === '-u' || tok === '--user') {
      const creds = consumeValue();
      const encoded = Buffer.from(creds, 'utf8').toString('base64');
      headers.push({ name: 'Authorization', value: `Basic ${encoded}` });
    } else if (tok === '-A' || tok === '--user-agent') {
      headers.push({ name: 'User-Agent', value: consumeValue() });
    } else if (tok === '-e' || tok === '--referer') {
      headers.push({ name: 'Referer', value: consumeValue() });
    } else if (
      tok === '-d' ||
      tok === '--data' ||
      tok === '--data-raw' ||
      tok === '--data-binary' ||
      tok === '--data-ascii' ||
      tok === '--data-urlencode'
    ) {
      dataParts.push(consumeValue());
    } else if (tok === '--json') {
      isJsonFlag = true;
      dataParts.push(consumeValue());
      if (!getHeaderValue(headers, 'content-type')) {
        headers.push({ name: 'Content-Type', value: 'application/json' });
      }
      if (!getHeaderValue(headers, 'accept')) {
        headers.push({ name: 'Accept', value: 'application/json' });
      }
    } else if (tok === '-G' || tok === '--get') {
      forceGet = true;
    } else if (tok === '-I' || tok === '--head') {
      explicitMethod = 'HEAD';
    } else if (tok === '--url') {
      url = consumeValue();
    } else if (CURL_FLAGS_WITH_VALUE.has(tok)) {
      consumeValue();
    } else if (tok.startsWith('-')) {
      // Boolean or unrecognized flag (e.g., -s, -L, -k, -v, -i, --compressed)
      continue;
    } else if (!url) {
      url = tok;
    }
  }

  if (!url) {
    throw new Error('Could not find URL in cURL command');
  }

  const urlParts = parseUrlParts(url);
  let queryParams = urlParts.queryParams;
  let finalUrl = urlParts.url;

  let method;
  if (forceGet) {
    method = 'GET';
  } else if (explicitMethod) {
    method = explicitMethod;
  } else if (dataParts.length > 0) {
    method = 'POST';
  } else {
    method = 'GET';
  }

  let body = null;
  let bodyType = 'none';
  const contentType = getHeaderValue(headers, 'content-type');

  if (dataParts.length > 0) {
    const rawJoined = dataParts.join('&');
    if (forceGet) {
      const extraParams = [];
      for (const [k, v] of new URLSearchParams(rawJoined).entries()) {
        extraParams.push({ name: k, value: v });
      }
      queryParams = mergeQueryParams(queryParams, extraParams);
      const u = new URL(urlParts.url.startsWith('http') ? urlParts.url : `http://localhost${urlParts.url}`);
      for (const p of extraParams) {
        u.searchParams.append(p.name, p.value);
      }
      finalUrl = urlParts.baseUrl ? u.toString() : `${u.pathname}${u.search}`;
    } else {
      ({ body, bodyType } = parseBodyContent(rawJoined, contentType, isJsonFlag));
    }
  }

  return {
    method,
    url: finalUrl,
    baseUrl: urlParts.baseUrl,
    path: urlParts.path,
    queryParams,
    headers,
    body,
    bodyType,
    contentType,
  };
}

/**
 * Parse one or more cURL commands from text.
 * @param {string} input
 * @returns {NormalizedRequest[]}
 */
export function parseCurl(input) {
  if (typeof input !== 'string' || !input.trim()) {
    throw new Error('cURL input must be a non-empty string');
  }

  const commands = splitCurlCommands(input).filter((cmd) => {
    const trimmed = cmd.trim();
    return trimmed && !trimmed.startsWith('#');
  });

  if (commands.length === 0) {
    throw new Error('No cURL commands found in input');
  }

  return commands.map((cmd) => {
    const tokens = tokenizeShellArgs(cmd);
    return parseSingleCurlTokens(tokens);
  });
}

/**
 * Auto-detect HAR 1.2 JSON vs cURL command(s) and parse into normalized requests.
 * @param {string|Record<string, any>} input
 * @returns {{ format: 'har'|'curl', requests: NormalizedRequest[] }}
 */
export function parseInput(input) {
  if (typeof input === 'object' && input !== null) {
    return { format: 'har', requests: parseHar(input) };
  }

  if (typeof input !== 'string' || !input.trim()) {
    throw new Error('Input must be a non-empty HAR JSON or cURL command string');
  }

  const trimmed = input.trim();
  if (trimmed.startsWith('{')) {
    return { format: 'har', requests: parseHar(trimmed) };
  }

  return { format: 'curl', requests: parseCurl(trimmed) };
}
