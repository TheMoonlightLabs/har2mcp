import test from 'node:test';
import assert from 'node:assert/strict';
import { convert, REDACTED } from '../src/index.mjs';

const SAMPLE_CURL = `curl -X GET "https://api.example.com/v1/orders?api_key=sk_live_secret123&status=open" -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig" -H "X-Custom: ok"`;

const SAMPLE_CURL_POST = `curl -X POST "https://api.example.com/v1/orders" -H "Authorization: Bearer secret_tok" -H "Content-Type: application/json" -d '{"item":"book","qty":2}'`;

const SAMPLE_HAR = {
  log: {
    version: '1.2',
    entries: [
      {
        request: {
          method: 'GET',
          url: 'https://api.example.com/v1/users/42?token=secret_q',
          headers: [
            { name: 'Authorization', value: 'Bearer my_secret_token' },
            { name: 'Accept', value: 'application/json' },
          ],
          queryString: [{ name: 'token', value: 'secret_q' }],
        },
      },
      {
        request: {
          method: 'DELETE',
          url: 'https://api.example.com/v1/users/42',
          headers: [{ name: 'Cookie', value: 'session=abc123' }],
        },
      },
    ],
  },
};

test('cURL GET -> read-safe MCP tool with secret redaction', () => {
  const out = convert(SAMPLE_CURL, { format: 'mcp' });
  assert.ok(Array.isArray(out.tools));
  assert.equal(out.tools.length, 1);
  const serialized = JSON.stringify(out);
  assert.ok(!serialized.includes('sk_live_secret123'));
  assert.ok(!serialized.includes('eyJhbGciOiJIUzI1NiJ9'));
  assert.ok(serialized.includes('redacted credential'));
});

test('cURL POST -> disabledByDefault unless allowWrites is true', () => {
  const safe = convert(SAMPLE_CURL_POST, { format: 'mcp' });
  assert.equal(safe.tools[0].disabledByDefault, true);
  assert.equal(safe.tools[0].readOnly, false);

  const writable = convert(SAMPLE_CURL_POST, { format: 'mcp', allowWrites: true });
  assert.equal(writable.tools[0].disabledByDefault, false);
});

test('HAR 1.2 -> both MCP and OpenAPI 3.1 with redaction', () => {
  const out = convert(SAMPLE_HAR, { format: 'both' });
  assert.ok(out.mcp);
  assert.ok(out.openapi);
  assert.equal(out.openapi.openapi, '3.1.0');
  const serialized = JSON.stringify(out);
  assert.ok(!serialized.includes('my_secret_token'));
  assert.ok(!serialized.includes('secret_q'));
  assert.ok(!serialized.includes('session=abc123'));
});
