#!/usr/bin/env node
// Print the server's tools/list result as JSON: what every MCP client, the Conviso chat
// included, is offered. The chat keeps a copy as its test fixture:
//
//   node scripts/dump_tools.mjs ../../cvs-agent-chat/tests/fixtures/tools_list.json
//
// With a path the file is written only once the list arrived, so a failure leaves the old
// fixture in place (a shell redirect would already have emptied it). Without one the JSON
// goes to stdout. Any failure exits non-zero.
//
// Boots the real server over stdio, so the output is exactly what a client receives.
import { spawn } from 'node:child_process';
import { renameSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const outPath = process.argv[2];

const SERVER = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'conviso_mcp', 'server.js');

const child = spawn(process.execPath, [SERVER], {
  env: { PATH: process.env.PATH, CONVISO_API_KEY: 'dump-tools-not-a-key' },
  stdio: ['pipe', 'pipe', 'pipe'],
});

// Kept only to explain a failure.
let serverLog = '';
child.stderr.on('data', (chunk) => { serverLog += chunk; });

function fail(message) {
  clearTimeout(timer);
  child.kill();
  console.error(message);
  if (serverLog) console.error(serverLog.trim());
  process.exit(1);
}

const timer = setTimeout(() => fail('timed out waiting for tools/list'), 10_000);

child.on('exit', (code) => fail(`the server exited (${code}) before answering tools/list`));

let buf = '';
child.stdout.on('data', (chunk) => {
  buf += chunk;
  let newline;
  while ((newline = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, newline);
    buf = buf.slice(newline + 1);
    let message;
    try { message = JSON.parse(line); } catch { continue; }
    if (message.id !== 1) continue;
    if (!Array.isArray(message.result?.tools)) {
      fail(`tools/list failed: ${JSON.stringify(message.error ?? message)}`);
    }
    clearTimeout(timer);
    child.removeAllListeners('exit');
    child.kill();
    const json = `${JSON.stringify(message.result, null, 2)}\n`;
    if (outPath) {
      writeFileSync(`${outPath}.tmp`, json);
      renameSync(`${outPath}.tmp`, outPath);
    } else {
      process.stdout.write(json);
    }
  }
});

child.stdin.write(`${JSON.stringify({
  jsonrpc: '2.0', id: 0, method: 'initialize',
  params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'dump-tools', version: '1' } },
})}\n`);
child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })}\n`);
