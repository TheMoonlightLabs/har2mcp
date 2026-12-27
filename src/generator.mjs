import { redactRequests, isSensitiveHeader, REDACTED } from './redact.mjs';

const READ_ONLY_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

const NOISE_HEADERS = new Set([
  'host',
  'content-length',
  'connection',
  'keep-alive',
  'accept-encoding',
  'transfer-encoding',
  'upgrade-insecure-requests',
]);

function isNoiseHeader(name) {
  const lower = String(name || '').toLowerCase();
  return NOISE_HEADERS.has(lower) || lower.startsWith('sec-fetch-') || lower.startsWith('sec-ch-ua');
}

/**
 * Determine if an HTTP method is mutating (non-read-only).
 * @param {string} method
 * @returns {boolean}
 */
export function isMutatingMethod(method) {
  const upper = String(method || 'GET').toUpperCase();
  if (MUTATING_METHODS.has(upper)) return true;
  return !READ_ONLY_METHODS.has(upper);
}

/**
 * Build a deterministic, valid MCP tool / OpenAPI operationId identifier.
 * @param {string} method
 * @param {string} path
 * @param {Set<string>} usedNames
 * @returns {string}
 */
function buildOperationName(method, path, usedNames) {
  const cleanMethod = String(method || 'GET').toLowerCase().replace(/[^a-z0-9]/g, '');
  const cleanPath = String(path || '/')
    .replace(/^\/+|\/+$/g, '')
    .replace(/[^a-zA-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();

  let base = cleanPath ? `${cleanMethod}_${cleanPath}` : `${cleanMethod}_root`;
  if (base.length > 58) {
    base = base.slice(0, 58).replace(/_+$/g, '');
  }

  let candidate = base;
  let counter = 2;
  while (usedNames.has(candidate)) {
    candidate = `${base}_${counter}`;
    counter++;
  }
  usedNames.add(candidate);
  return candidate;
}

/**
 * Infer a JSON Schema (compatible with JSON Schema 2020-12 / OpenAPI 3.1) from a JS value.
 * @param {unknown} value
 * @returns {Record<string, any>}
 */
export function inferJsonSchema(value) {
  if (value === null || value === undefined) {
    return { type: 'null' };
  }
  if (typeof value === 'string') {
    return { type: 'string' };
  }
  if (typeof value === 'number') {
    return { type: Number.isInteger(value) ? 'integer' : 'number' };
  }
  if (typeof value === 'boolean') {
    return { type: 'boolean' };
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      return { type: 'array', items: {} };
    }
    const itemSchemas = value.map((item) => inferJsonSchema(item));
    return {
      type: 'array',
      items: mergeSchemas(itemSchemas),
    };
  }
  if (typeof value === 'object') {
    const properties = {};
    const required = [];
    for (const [k, v] of Object.entries(value)) {
      properties[k] = inferJsonSchema(v);
      required.push(k);
    }
    const schema = {
      type: 'object',
      properties,
    };
    if (required.length > 0) {
      schema.required = required;
    }
    return schema;
  }
  return {};
}

/**
 * Merge multiple inferred JSON schemas from different samples of the same endpoint.
 * @param {Array<Record<string, any>>} schemas
 * @returns {Record<string, any>}
 */
function mergeSchemas(schemas) {
  const valid = schemas.filter((s) => s && typeof s === 'object' && Object.keys(s).length > 0);
  if (valid.length === 0) return {};
  if (valid.length === 1) return valid[0];

  const types = new Set(valid.map((s) => s.type).filter(Boolean));
  if (types.size === 1 && types.has('object')) {
    const mergedProps = {};
    const counts = new Map();
    for (const s of valid) {
      for (const [k, propSchema] of Object.entries(s.properties || {})) {
        if (!mergedProps[k]) mergedProps[k] = [];
        mergedProps[k].push(propSchema);
        counts.set(k, (counts.get(k) || 0) + 1);
      }
    }
    const properties = {};
    const required = [];
    for (const [k, list] of Object.entries(mergedProps)) {
      properties[k] = mergeSchemas(list);
      if (counts.get(k) === valid.length) {
        required.push(k);
      }
    }
    const out = { type: 'object', properties };
    if (required.length > 0) out.required = required;
    return out;
  }

  if (types.size === 1 && types.has('array')) {
    return {
      type: 'array',
      items: mergeSchemas(valid.map((s) => s.items).filter(Boolean)),
    };
  }

  if (types.size === 1) {
    return valid[0];
  }

  // integer + number collapses cleanly to number
  if (types.size === 2 && types.has('integer') && types.has('number')) {
    return { type: 'number' };
  }

  return { type: [...types] };
}

/**
 * Detect auth scheme hints from raw requests before redaction, without retaining secrets.
 * @param {Array<import('./parser.mjs').NormalizedRequest>} rawRequests
 */
function detectSecurityHints(rawRequests) {
  const hints = new Map();
  for (const req of rawRequests) {
    const key = `${String(req.method || 'GET').toUpperCase()} ${req.path || '/'}`;
    const set = hints.get(key) || new Set();
    for (const h of req.headers || []) {
      const lower = String(h.name || '').toLowerCase();
      const val = String(h.value || '');
      if (lower === 'authorization') {
        if (/^basic\s+/i.test(val)) {
          set.add('basicAuth');
        } else {
          set.add('bearerAuth');
        }
      } else if (lower === 'cookie') {
        set.add('cookieAuth');
      } else if (isSensitiveHeader(h.name)) {
        set.add(`header:${h.name}`);
      }
    }
    hints.set(key, set);
  }
  return hints;
}

/**
 * Group normalized (redacted) requests by (method, path).
 * @param {Array<import('./parser.mjs').NormalizedRequest>} requests
 */
function groupRequests(requests) {
  const groups = new Map();
  const usedNames = new Set();

  for (const req of requests) {
    const method = String(req.method || 'GET').toUpperCase();
    const path = req.path || '/';
    const key = `${method} ${path}`;

    let group = groups.get(key);
    if (!group) {
      group = {
        key,
        name: buildOperationName(method, path, usedNames),
        method,
        path,
        baseUrls: new Set(),
        queryParams: new Map(),
        headers: new Map(),
        bodies: [],
        contentTypes: new Set(),
        responses: new Map(),
      };
      groups.set(key, group);
    }

    if (req.baseUrl) {
      group.baseUrls.add(req.baseUrl);
    }

    for (const q of req.queryParams || []) {
      if (!q.name) continue;
      if (!group.queryParams.has(q.name)) {
        group.queryParams.set(q.name, q.value);
      }
    }

    for (const h of req.headers || []) {
      if (!h.name || isNoiseHeader(h.name)) continue;
      const lower = h.name.toLowerCase();
      if (!group.headers.has(lower)) {
        group.headers.set(lower, { name: h.name, value: h.value });
      }
    }

    if (req.body !== null && req.body !== undefined && req.bodyType !== 'none') {
      group.bodies.push(req.body);
      if (req.contentType) {
        group.contentTypes.add(req.contentType.split(';')[0].trim());
      } else if (req.bodyType === 'json') {
        group.contentTypes.add('application/json');
      } else if (req.bodyType === 'form') {
        group.contentTypes.add('application/x-www-form-urlencoded');
      } else {
        group.contentTypes.add('text/plain');
      }
    }

    if (req.responseStatus) {
      const statusKey = String(req.responseStatus);
      if (!group.responses.has(statusKey)) {
        group.responses.set(statusKey, {
          status: statusKey,
          contentType: req.responseContentType
            ? req.responseContentType.split(';')[0].trim()
            : 'application/json',
          body: req.responseBody ?? null,
        });
      }
    }
  }

  return [...groups.values()];
}

/**
 * Generate MCP tool definitions from normalized requests.
 * Read-only by default: POST/PUT/PATCH/DELETE are marked `readOnly: false` and `disabledByDefault: true`
 * unless `options.allowWrites` is true.
 *
 * @param {Array<import('./parser.mjs').NormalizedRequest>} rawRequests
 * @param {{ allowWrites?: boolean }} [options]
 */
export function generateMcpTools(rawRequests, options = {}) {
  const allowWrites = Boolean(options.allowWrites);
  const redactedRequests = redactRequests(rawRequests);
  const groups = groupRequests(redactedRequests);

  const tools = groups.map((group) => {
    const mutating = isMutatingMethod(group.method);
    const readOnly = !mutating;
    const disabledByDefault = mutating ? !allowWrites : false;

    const properties = {};

    if (group.queryParams.size > 0) {
      const qProps = {};
      for (const [paramName, exampleVal] of group.queryParams.entries()) {
        qProps[paramName] = {
          type: 'string',
          description:
            exampleVal === REDACTED
              ? `Query parameter '${paramName}' (redacted credential)`
              : `Query parameter '${paramName}' (e.g. ${JSON.stringify(exampleVal)})`,
        };
      }
      properties.query = {
        type: 'object',
        description: 'URL query parameters',
        properties: qProps,
        additionalProperties: false,
      };
    }

    const exposedHeaders = [...group.headers.values()].filter(
      (h) => h.name.toLowerCase() !== 'content-type'
    );
    if (exposedHeaders.length > 0) {
      const hProps = {};
      for (const h of exposedHeaders) {
        hProps[h.name] = {
          type: 'string',
          description:
            h.value === REDACTED
              ? `Request header '${h.name}' (redacted credential)`
              : `Request header '${h.name}'`,
        };
      }
      properties.headers = {
        type: 'object',
        description: 'HTTP request headers',
        properties: hProps,
        additionalProperties: true,
      };
    }

    if (group.bodies.length > 0) {
      const bodySchemas = group.bodies.map((b) => inferJsonSchema(b));
      properties.body = mergeSchemas(bodySchemas);
    }

    const baseUrl = [...group.baseUrls][0] || '';
    const targetDisplay = baseUrl ? `${baseUrl}${group.path}` : group.path;
    const gateNote = disabledByDefault
      ? ' [Write operation: disabled by default; pass --allow-writes to enable]'
      : '';

    return {
      name: group.name,
      description: `${group.method} ${targetDisplay}${gateNote}`,
      method: group.method,
      path: group.path,
      baseUrl,
      readOnly,
      disabledByDefault,
      annotations: {
        readOnlyHint: readOnly,
        destructiveHint: mutating,
        idempotentHint:
          READ_ONLY_METHODS.has(group.method) ||
          group.method === 'PUT' ||
          group.method === 'DELETE',
      },
      inputSchema: {
        type: 'object',
        properties,
        additionalProperties: false,
      },
    };
  });

  return {
    schemaVersion: '1.0',
    allowWrites,
    tools,
  };
}

/**
 * Generate an OpenAPI 3.1.0 JSON specification from normalized requests.
 *
 * @param {Array<import('./parser.mjs').NormalizedRequest>} rawRequests
 * @param {{ title?: string, version?: string, description?: string, allowWrites?: boolean }} [options]
 */
export function generateOpenApi(rawRequests, options = {}) {
  const allowWrites = Boolean(options.allowWrites);
  const securityHints = detectSecurityHints(rawRequests);
  const redactedRequests = redactRequests(rawRequests);
  const groups = groupRequests(redactedRequests);

  const allServers = new Set();
  const paths = {};
  const securitySchemes = {};

  for (const group of groups) {
    for (const base of group.baseUrls) {
      allServers.add(base);
    }

    if (!paths[group.path]) {
      paths[group.path] = {};
    }

    const mutating = isMutatingMethod(group.method);
    const readOnly = !mutating;
    const disabledByDefault = mutating ? !allowWrites : false;

    const parameters = [];
    for (const [paramName, exampleVal] of group.queryParams.entries()) {
      parameters.push({
        name: paramName,
        in: 'query',
        required: false,
        schema: { type: 'string' },
        example: exampleVal,
      });
    }

    for (const h of group.headers.values()) {
      const lower = h.name.toLowerCase();
      if (lower === 'content-type' || lower === 'authorization' || lower === 'cookie') {
        continue;
      }
      parameters.push({
        name: h.name,
        in: 'header',
        required: false,
        schema: { type: 'string' },
        example: h.value,
      });
    }

    const operation = {
      operationId: group.name,
      summary: `${group.method} ${group.path}`,
      'x-mcp': {
        readOnly,
        disabledByDefault,
      },
    };

    if (parameters.length > 0) {
      operation.parameters = parameters;
    }

    if (group.bodies.length > 0) {
      const mediaType = [...group.contentTypes][0] || 'application/json';
      const bodySchema = mergeSchemas(group.bodies.map((b) => inferJsonSchema(b)));
      operation.requestBody = {
        required: true,
        content: {
          [mediaType]: {
            schema: bodySchema,
            example: group.bodies[0],
          },
        },
      };
    }

    const hints = securityHints.get(group.key);
    if (hints && hints.size > 0) {
      const opSecurity = [];
      for (const hint of hints) {
        if (hint === 'bearerAuth') {
          securitySchemes.bearerAuth = {
            type: 'http',
            scheme: 'bearer',
          };
          opSecurity.push({ bearerAuth: [] });
        } else if (hint === 'basicAuth') {
          securitySchemes.basicAuth = {
            type: 'http',
            scheme: 'basic',
          };
          opSecurity.push({ basicAuth: [] });
        } else if (hint === 'cookieAuth') {
          securitySchemes.cookieAuth = {
            type: 'apiKey',
            in: 'cookie',
            name: 'session',
          };
          opSecurity.push({ cookieAuth: [] });
        } else if (hint.startsWith('header:')) {
          const headerName = hint.slice('header:'.length);
          const schemeKey = headerName.replace(/[^a-zA-Z0-9_]/g, '_') || 'apiKeyAuth';
          securitySchemes[schemeKey] = {
            type: 'apiKey',
            in: 'header',
            name: headerName,
          };
          opSecurity.push({ [schemeKey]: [] });
        }
      }
      if (opSecurity.length > 0) {
        operation.security = opSecurity;
      }
    }

    const responses = {};
    if (group.responses.size > 0) {
      for (const [status, resInfo] of group.responses.entries()) {
        const resObj = {
          description: `HTTP ${status} response`,
        };
        if (resInfo.body !== null && resInfo.body !== undefined) {
          resObj.content = {
            [resInfo.contentType]: {
              schema: inferJsonSchema(resInfo.body),
              example: resInfo.body,
            },
          };
        }
        responses[status] = resObj;
      }
    } else {
      responses['200'] = {
        description: 'Successful response',
      };
    }
    operation.responses = responses;

    paths[group.path][group.method.toLowerCase()] = operation;
  }

  const spec = {
    openapi: '3.1.0',
    info: {
      title: options.title || 'Generated API',
      version: options.version || '1.0.0',
      description: options.description || 'Generated by har2mcp from captured HTTP traffic',
    },
    servers:
      allServers.size > 0
        ? [...allServers].map((url) => ({ url }))
        : [{ url: '/' }],
    paths,
  };

  if (Object.keys(securitySchemes).length > 0) {
    spec.components = { securitySchemes };
  }

  return spec;
}
