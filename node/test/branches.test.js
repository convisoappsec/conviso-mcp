import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  GraphQLClient,
  buildIssuesVariables,
  buildSourceCodeVulnerabilityInput,
  branchNameList,
  compactBranch,
} from '../src/conviso_mcp/graphql_client.js';

function mockClient(response = {}) {
  const client = new GraphQLClient('https://example.invalid/graphql', 'test');
  const calls = [];
  client.execute = async (query, variables) => {
    calls.push({ query, variables });
    return typeof response === 'function' ? response(query, variables) : response;
  };
  return { client, calls };
}

test('get_issues: without a branch filter the Platform default (default branch only) is kept', () => {
  const { filters } = buildIssuesVariables(248, 1, 10, {});
  assert.equal('branchNames' in filters, false);
  assert.equal('allBranches' in filters, false);
});

test('get_issues: branch names are sent exact, trimmed and once; all_branches only when true', () => {
  const { filters } = buildIssuesVariables(248, 1, 10, { branchNames: [' main ', 'main', '', 'feature/X'], allBranches: true });
  assert.deepEqual(filters.branchNames, ['main', 'feature/X']);
  assert.equal(filters.allBranches, true);
  assert.equal('allBranches' in buildIssuesVariables(248, 1, 10, { allBranches: false }).filters, false);
  assert.deepEqual(branchNameList('main'), []);
});

test('issue reads carry the branch: name in the list, id/name/default in the detail', async () => {
  const { client, calls } = mockClient({});
  await client.getIssues(1, {});
  await client.get_issue_by_id(2, false);
  await client.get_issue_by_id(2, true);
  assert.match(calls[0].query, /asset \{ id name \}\s*branch \{ name \}/);
  for (const { query } of calls.slice(1)) assert.match(query, /branch \{\s*id\s*name\s*default\s*\}/);
});

test('get_asset returns the default branch of a repository', async () => {
  const { client, calls } = mockClient({});
  await client.get_asset_by_id(9);
  assert.match(calls[0].query, /defaultBranch \{\s*id\s*name\s*\}/);
});

test('get_branches: one asset, 30 per page by default, pending counts by severity', async () => {
  const { client, calls } = mockClient({
    branches: {
      collection: [
        {
          id: '11', name: 'main', default: true, synthetic: false,
          pendingVulnerabilitiesStats: [
            { value: 'LOW', count: 4 }, { value: 'CRITICAL', count: 1 }, { value: 'HIGH', count: 0 },
          ],
        },
        { id: '12', name: 'feature/x', default: false, synthetic: true, pendingVulnerabilitiesStats: [] },
      ],
      metadata: { totalCount: 2 },
    },
  });
  const data = await client.get_branches(7, { assetId: 9 });
  assert.match(calls[0].query, /branches\(companyId: \$companyId, assetId: \$assetId, page: \$page, limit: \$limit\)/);
  assert.deepEqual(calls[0].variables, { companyId: 7, assetId: 9, page: 1, limit: 30 });
  assert.deepEqual(data.branches.collection, [
    { id: '11', name: 'main', default: true, pending_vulnerabilities: { total: 5, CRITICAL: 1, LOW: 4 } },
    { id: '12', name: 'feature/x', synthetic: true, pending_vulnerabilities: { total: 0 } },
  ]);
  // Severity keys keep the order of severity, not of the answer.
  assert.deepEqual(Object.keys(data.branches.collection[0].pending_vulnerabilities), ['total', 'CRITICAL', 'LOW']);
});

test('compactBranch leaves anything that is not a branch alone', () => {
  assert.equal(compactBranch(null), null);
  assert.deepEqual(compactBranch({ id: '1', name: 'main' }), { id: '1', name: 'main', pending_vulnerabilities: { total: 0 } });
});

test('get_scan_histories: branch names join the raw filters and the branch is returned', async () => {
  const { client, calls } = mockClient({});
  await client.get_scan_histories(1, { branchNames: ['main'], filters: { statuses: ['DONE'] } });
  await client.get_scan_histories(1, { filters: { statuses: ['DONE'] } });
  await client.get_scan_histories(1, {});
  assert.deepEqual(calls[0].variables.filters, { statuses: ['DONE'], branchNames: ['main'] });
  assert.deepEqual(calls[1].variables.filters, { statuses: ['DONE'] });
  assert.equal(calls[2].variables.filters, undefined);
  assert.match(calls[0].query, /asset \{ id name \} branch \{ name \}/);
});

test('get_sbom_components: branch_id picks the branch, otherwise each default branch', async () => {
  const { client, calls } = mockClient({});
  await client.get_sbom_components(1, { branchId: 33, search: { name: 'lodash' } });
  await client.get_sbom_components(1, { search: { name: 'lodash' } });
  assert.deepEqual(calls[0].variables.search, { name: 'lodash', branchId: 33 });
  assert.deepEqual(calls[1].variables.search, { name: 'lodash' });
  assert.match(calls[0].query, /branch \{ name \}/);
});

test('create_source_code_vulnerability sends branch_id as branchId', () => {
  assert.equal(buildSourceCodeVulnerabilityInput({ branch_id: 5 }).input.branchId, 5);
  assert.equal('branchId' in buildSourceCodeVulnerabilityInput({}).input, false);
});
