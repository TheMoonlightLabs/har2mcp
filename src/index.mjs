import { parseInput, parseHar, parseCurl } from './parser.mjs';
import {
  REDACTED,
  isSensitiveHeader,
  isSensitiveKey,
  redactString,
  redactHeaders,
  redactQueryParams,
  redactUrl,
  redactValue,
  redactRequest,
  redactRequests,
} from './redact.mjs';
import {
  isMutatingMethod,
  inferJsonSchema,
  generateMcpTools,
  generateOpenApi,
} from './generator.mjs';

/**
 * Convert HAR 1.2 JSON or cURL command(s) into redacted MCP tools, OpenAPI 3.1 spec, or both.
 *
 * @param {string|Record<string, any>} input
 * @param {{
 *   format?: 'mcp'|'openapi'|'both',
 *   allowWrites?: boolean,
 *   title?: string,
 *   version?: string,
 *   description?: string,
 * }} [options]
 */
export function convert(input, options = {}) {
  const format = options.format || 'mcp';
  if (format !== 'mcp' && format !== 'openapi' && format !== 'both') {
    throw new Error(`Unsupported format '${format}'. Expected 'mcp', 'openapi', or 'both'.`);
  }

  const { requests } = parseInput(input);

  if (format === 'mcp') {
    return generateMcpTools(requests, options);
  }
  if (format === 'openapi') {
    return generateOpenApi(requests, options);
  }

  return {
    mcp: generateMcpTools(requests, options),
    openapi: generateOpenApi(requests, options),
  };
}

export {
  parseInput,
  parseHar,
  parseCurl,
  REDACTED,
  isSensitiveHeader,
  isSensitiveKey,
  redactString,
  redactHeaders,
  redactQueryParams,
  redactUrl,
  redactValue,
  redactRequest,
  redactRequests,
  isMutatingMethod,
  inferJsonSchema,
  generateMcpTools,
  generateOpenApi,
};
