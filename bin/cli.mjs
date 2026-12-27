#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { convert } from '../src/index.mjs';

function printHelp() {
  console.log(`har2mcp - Convert HAR 1.2 JSON or cURL commands into read-safe MCP tools & OpenAPI 3.1

Usage:
  har2mcp <file|-> [--format mcp|openapi|both] [--allow-writes]

Options:
  --format <fmt>   Output format: mcp (default), openapi, or both
  --allow-writes   Enable mutating HTTP methods (POST/PUT/PATCH/DELETE) in MCP tools
  -h, --help       Show this help message`);
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
  printHelp();
  process.exit(0);
}

let fileArg = null;
let format = 'mcp';
let allowWrites = false;

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--format') {
    format = args[++i];
  } else if (a === '--allow-writes') {
    allowWrites = true;
  } else if (!fileArg) {
    fileArg = a;
  }
}

if (!fileArg) {
  console.error('Error: missing input file or "-" for stdin.');
  process.exit(1);
}

const raw = fileArg === '-' ? readFileSync(0, 'utf8') : readFileSync(fileArg, 'utf8');
const result = convert(raw, { format, allowWrites });
console.log(JSON.stringify(result, null, 2));
