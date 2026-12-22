#!/usr/bin/env node
// Print the server's tools/list result as JSON: what an MCP client is offered. The Conviso
// chat keeps a copy as its test fixture, taken in HTTP mode, the way its sidecar runs:
//
//   node scripts/dump_tools.mjs --http ../../cvs-agent-chat/tests/fixtures/tools_list.json
//
// The two modes differ: only stdio offers the tools that read files from the user's
// computer (upload_attachment, evidence_files in change_issue_status).
//
// With a path the file is written only once the list arrived, so a failure leaves the old
// fixture in place (a shell redirect would already have emptied it). Without one the JSON
// goes to stdout. Any failure exits non-zero.
//
// Boots the real server, so the output is exactly what a client receives.
import { spawn } from 'node:child_process';
import { renameSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const args = process.argv.slice(2);
const httpMode = args.includes('--http');
const outPath = args.find((a) => a !== '--http');

const SERVER = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'conviso_mcp', 'server.js');

async function freePort() {
  const srv = net.createServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  return port;
}

const port = httpMode ? await freePort() : null;
const child = spawn(process.execPath, [SERVER], {
  env: {
    PATH: process.env.PATH,
    CONVISO_API_KEY: 'dump-tools-not-a-key',
    ...(httpMode && { PORT: String(port), CONVISO_MCP_HOST: '127.0.0.1' }),
  },
  stdio: ['pipe', 'pipe', 'pipe'],
});

// Kept only to explain a failure.
let serverLog = '';

function fail(message) {
  clearTimeout(timer);
  child.kill();
  console.error(message);
  if (serverLog) console.error(serverLog.trim());
  process.exit(1);
}

const timer = setTimeout(() => fail('timed out waiting for tools/list'), 10_000);

child.on('exit', (code) => fail(`the server exited (${code}) before answering tools/list`));

function done(result) {
  if (!Array.isArray(result?.tools)) fail(`tools/list failed: ${JSON.stringify(result)}`);
  clearTimeout(timer);
  child.removeAllListeners('exit');
  child.kill();
  const json = `${JSON.stringify(result, null, 2)}\n`;
  if (outPath) {
    writeFileSync(`${outPath}.tmp`, json);
    renameSync(`${outPath}.tmp`, outPath);
  } else {
    process.stdout.write(json);
  }
}

const TOOLS_LIST = { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} };

if (httpMode) {
  // Stateless HTTP: tools/list needs no initialize. Asked once the server says it listens.
  let asked = false;
  child.stderr.on('data', async (chunk) => {
    serverLog += chunk;
    if (asked || !serverLog.includes('running on HTTP')) return;
    asked = true;
    try {
      const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-06-18' },
        body: JSON.stringify(TOOLS_LIST),
      });
      const message = await res.json();
      done(message.result ?? message.error ?? message);
    } catch (err) {
      fail(`tools/list failed: ${err.message}`);
    }
  });
} else {
  child.stderr.on('data', (chunk) => { serverLog += chunk; });
  let buf = '';
  child.stdout.on('data', (chunk) => {
    buf += chunk;
    let newline;
    while ((newline = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, newline);
      buf = buf.slice(newline + 1);
      let message;
      try { message = JSON.parse(line); } catch { continue; }
      if (message.id === 1) done(message.result ?? message.error ?? message);
    }
  });

  child.stdin.write(`${JSON.stringify({
    jsonrpc: '2.0', id: 0, method: 'initialize',
    params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'dump-tools', version: '1' } },
  })}\n`);
  child.stdin.write(`${JSON.stringify(TOOLS_LIST)}\n`);
}
