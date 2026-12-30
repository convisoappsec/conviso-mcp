import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHost, getHostOperation, parseHostAddresses, validateHostAddress } from '../src/conviso_mcp/host_address.js';

test('accepts individual IPv4 and IPv6 literals', () => {
  for (const address of ['192.0.2.1', '2001:db8::1', '::ffff:192.0.2.1']) {
    assert.equal(validateHostAddress(' ' + address + ' '), address);
  }
});

test('rejects invalid addresses, zones, networks and service URLs', () => {
  for (const value of [null, 42, [], '', 'example.org', 'https://192.0.2.1',
    '192.0.2.1:443', '192.0.2.0/24', '2001:db8::/64', '192.0.2.1-5',
    '192.0.2.999', 'fe80::1%eth0', '192.0.2.1,192.0.2.2']) {
    assert.throws(() => validateHostAddress(value), TypeError);
  }
});

test('accepts pasted addresses and deduplicates equivalent literals', () => {
  assert.deepEqual(parseHostAddresses('192.0.2.1, 2001:DB8::1\r\n192.0.2.1 2001:db8:0::1'),
    ['192.0.2.1', '2001:DB8::1']);
});

test('rejects empty input and invalid batches without silently dropping networks', () => {
  for (const input of [null, ' , ', '192.0.2.1 192.0.2.0/24', '192.0.2.1,192.0.2.2-5']) {
    assert.throws(() => parseHostAddresses(input), TypeError);
  }
});

test('creates a single asynchronous operation and checks status without a second write', async () => {
  const calls = [];
  const gql = { execute(query, variables) {
    calls.push({ query, variables });
    return query.startsWith('mutation')
      ? { createNetworkAssets: { operation: { id: '42', state: 'pending' }, errors: [] } }
      : { networkAssetOperation: { id: '42', state: 'completed', createdCount: 2 } };
  } };
  const result = await createHost(gql, {
    company_id: 1, addresses: '192.0.2.2, 192.0.2.2 2001:db8::1', business_impact: 'MEDIUM',
    exploitability: 'INTERNET_FACING', tags: ['Inventory'],
  });
  assert.match(calls[0].query, /createNetworkAssets\(input: \$input\)/);
  assert.deepEqual(calls[0].variables.input, {
    companyId: 1, targets: '192.0.2.2\n2001:db8::1', expand: false, exclusions: null,
    networkZone: null, dataClassification: [], assetsTagList: ['Inventory'],
    businessImpact: 'MEDIUM', exploitability: 'INTERNET_FACING',
  });
  const status = await getHostOperation(gql, result.createNetworkAssets.operation.id);
  assert.equal(status.networkAssetOperation.createdCount, 2);
  assert.match(calls[1].query, /^query NetworkAssetOperation/);
  assert.deepEqual(calls[1].variables, { id: '42' });
  assert.equal(calls.length, 2);
});

test('rejects network targets before executing a write', () => {
  assert.throws(() => createHost({ execute: assert.fail }, { addresses: '192.0.2.0/24' }), /IPv4/);
});
