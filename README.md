# har2mcp

Zero-dependency Node.js 22 library, CLI, and Cloudflare Worker API that converts **HAR 1.2 JSON** or **cURL commands** into **secret-redacted, read-only-by-default MCP tools** and **OpenAPI 3.1** specs.

## Install & Test

```bash
npm install
npm test
```

## CLI Usage

```bash
# From cURL or HAR file (read-only by default)
npx har2mcp request.har --format both

# From stdin
echo 'curl -H "Authorization: Bearer secret" https://api.example.com/v1/items' | npx har2mcp - --format mcp

# Allow mutating methods (POST/PUT/PATCH/DELETE)
npx har2mcp request.har --format mcp --allow-writes
```

## Library Usage

```js
import { convert } from 'har2mcp';

const result = convert(curlOrHarInput, {
  format: 'both', // 'mcp' | 'openapi' | 'both'
  allowWrites: false,
});
```

## Security Guarantees
- Redacts `Authorization`, `Cookie`, `X-API-Key`, JWTs, Bearer tokens, and sensitive query parameters (`token`, `api_key`, `secret`, `password`) with `[REDACTED]`.
- Mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) are marked `readOnly: false` and `disabledByDefault: true` unless `allowWrites: true` is explicitly set.
