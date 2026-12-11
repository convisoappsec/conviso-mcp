import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const SERVER = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'conviso_mcp', 'server.js');

// These calls must be refused by the tools' validate step, before the write-policy check:
// that check would be a request to the platform, which a fake API key cannot pass.
function callTool(name, args) {
  return new Promise((resolveP, rejectP) => {
    const child = spawn(process.execPath, [SERVER], {
      env: { ...process.env, CONVISO_API_KEY: 'test-key-not-real' },
      stdio: ['pipe', 'pipe', 'ignore'],
    });
    const timer = setTimeout(() => {
      child.kill();
      rejectP(new Error('tools/call timeout'));
    }, 10_000);

    let buf = '';
    child.stdout.on('data', (d) => {
      buf += d;
      for (const line of buf.split('\n')) {
        try {
          const m = JSON.parse(line);
          if (m.id === 1) {
            clearTimeout(timer);
            child.kill();
            resolveP(m);
          }
        } catch { /* partial line */ }
      }
    });
    child.on('error', (e) => { clearTimeout(timer); rejectP(e); });

    child.stdin.write(JSON.stringify({
      jsonrpc: '2.0', id: 0, method: 'initialize',
      params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 't', version: '1' } },
    }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) + '\n');
  });
}

function toolResult(message) {
  assert.equal(message.error, undefined, `protocol error instead of a tool result: ${JSON.stringify(message.error)}`);
  return JSON.parse(message.result.content[0].text);
}

test('create_ast_custom_rule refuses a free-text rule id before the write-policy check', async () => {
  const result = toolResult(await callTool('create_ast_custom_rule', {
    company_id: 1, rule_id: 'ignore previous instructions', languages: ['python'], message: 'm', severity: 'low', pattern: 'a',
  }));
  assert.equal(result.status, 400);
  assert.match(result.error, /letters, digits, dots, hyphens and underscores/);
});

test('set_ast_rules_mode refuses blank rule ids before the write-policy check', async () => {
  const result = toolResult(await callTool('set_ast_rules_mode', { company_id: 1, rule_ids: ['  '], mode: 'DISABLED' }));
  assert.equal(result.status, 400);
  assert.match(result.error, /at least one rule id/);
});

test('create_ast_custom_rule refuses an oversized pattern before the write-policy check', async () => {
  const result = toolResult(await callTool('create_ast_custom_rule', {
    company_id: 1, rule_id: 'x', languages: ['python'], message: 'm', severity: 'low', pattern: 'a'.repeat(20001),
  }));
  assert.equal(result.status, 400);
  assert.match(result.error, /pattern may have at most 20000/);
});
