import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

test('host tools respect company policy and track async creation over stdio', { timeout: 15000 }, async t => {
  const writes = [];
  let allow = false;
  const api = createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    const { query, variables } = JSON.parse(body);
    let data;
    if (query.includes('enableMcpWrite')) {
      data = { company: { policies: { enableMcpWrite: allow } } };
    } else if (query.includes('createNetworkAssets')) {
      writes.push(variables.input);
      data = { createNetworkAssets: { operation: { id: '42', state: 'pending' }, errors: [] } };
    } else if (query.includes('networkAssetOperation') && variables.id === '42') {
      data = { networkAssetOperation: { id: '42', state: 'completed', createdCount: 1 } };
    }
    res.writeHead(data ? 200 : 400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ data }));
  });
  api.listen(0, '127.0.0.1');
  await once(api, 'listening');
  t.after(() => api.close());
  const client = new Client({ name: 'host-test', version: '1' });
  t.after(() => client.close());
  await client.connect(new StdioClientTransport({
    command: process.execPath,
    args: [fileURLToPath(new URL('../src/conviso_mcp/server.js', import.meta.url))],
    env: { CONVISO_BASE_URL: 'http://127.0.0.1:' + api.address().port, CONVISO_API_KEY: 'mock-only' },
    stderr: 'ignore',
  }));
  const call = async (name, args) => JSON.parse((await client.callTool({ name, arguments: args })).content[0].text);
  const args = { company_id: 1, addresses: '192.0.2.1' };
  assert.match(JSON.stringify(await call('create_host', args)), /disabled by company/i);
  assert.equal(writes.length, 0);
  allow = true;
  const { createNetworkAssets } = await call('create_host', args);
  assert.equal(createNetworkAssets.operation.state, 'pending');
  const { networkAssetOperation } = await call('get_host_operation', { operation_id: createNetworkAssets.operation.id });
  assert.equal(networkAssetOperation.state, 'completed');
  assert.equal(networkAssetOperation.createdCount, 1);
  assert.deepEqual(writes.map(input => input.targets), [args.addresses]);
});
