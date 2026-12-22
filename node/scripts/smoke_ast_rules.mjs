#!/usr/bin/env node
/**
 * Manual smoke test of the Conviso AST rule tools against the real Conviso API.
 * Not part of `npm test` (it needs a real API key and writes to a real company).
 *
 * Usage (from node/):
 *   CONVISO_API_KEY=... node scripts/smoke_ast_rules.mjs --company <id> [--asset <id>]
 *
 * Steps: list -> rules the scanner rejects are refused before any request -> create a custom
 * rule that matches no real code, with a narrowing field -> disable it at company level ->
 * (with --asset) disable it on the asset -> enable at company level and check the asset keeps
 * its own mode -> disable it at company level again -> delete it (then clearing every level
 * where it is disabled) -> check nothing is left disabled. With --asset, the asset must not have its own SAST settings yet: the script then
 * removes the ones it created, so the asset follows the company again.
 */
import 'dotenv/config';
import { GraphQLClient } from '../src/conviso_mcp/graphql_client.js';

const argv = process.argv.slice(2);
const arg = (name) => {
  const i = argv.indexOf(name);
  return i >= 0 ? Number(argv[i + 1]) : null;
};
const companyId = arg('--company');
const assetId = arg('--asset');

if (!process.env.CONVISO_API_KEY || !Number.isInteger(companyId) || (assetId !== null && !Number.isInteger(assetId))) {
  console.error('Usage: CONVISO_API_KEY=... node scripts/smoke_ast_rules.mjs --company <id> [--asset <id>]');
  process.exit(1);
}

const gql = new GraphQLClient('https://app.convisoappsec.com/graphql', process.env.CONVISO_API_KEY);
const ruleId = `custom.mcp-smoke-${Date.now().toString(36)}`;
let failures = 0;
// What the run changed on the platform and has not undone yet; cleanup() undoes it on any exit.
const pending = { rule: false, assetSast: false };

async function restoreAssetSast() {
  const data = await gql.execute(`mutation($input: DeleteAstConfigInput!) { deleteAstConfig(input: $input) { errors } }`,
    { input: { companyId: String(companyId), assetId: String(assetId), section: 'sast' } });
  pending.assetSast = false;
  return data.deleteAstConfig.errors;
}

async function cleanup() {
  if (pending.rule) {
    console.log(`\n# cleanup: deleting ${ruleId}`);
    try {
      await gql.delete_ast_custom_rule({ company_id: companyId, rule_id: ruleId });
      pending.rule = false;
    } catch (err) {
      console.log(`  ✗ could not delete ${ruleId}: ${err.publicMessage || err.message}. Delete it in the platform.`);
    }
  }
  if (pending.assetSast) {
    console.log(`\n# cleanup: restoring asset ${assetId} to the company SAST settings`);
    try {
      console.log(`  errors: ${JSON.stringify(await restoreAssetSast())}`);
    } catch (err) {
      console.log(`  ✗ could not restore asset ${assetId}: ${err.message}. Use Restore Defaults in its SAST settings.`);
    }
  }
}

async function step(label, fn) {
  console.log(`\n# ${label}`);
  try {
    return await fn();
  } catch (err) {
    failures += 1;
    console.log(`  ✗ ${err.publicMessage || err.message}`);
    if (err.publicData) console.log(`  ${JSON.stringify(err.publicData)}`);
    if (err.graphqlErrors) console.log(`  ${JSON.stringify(err.graphqlErrors)}`);
    return null;
  }
}

function expect(label, actual, expected) {
  const okay = JSON.stringify(actual) === JSON.stringify(expected);
  if (!okay) failures += 1;
  console.log(`  ${okay ? '✓' : '✗'} ${label}: ${JSON.stringify(actual)}${okay ? '' : ` (expected ${JSON.stringify(expected)})`}`);
}

async function modeOf(level) {
  const r = await gql.get_ast_rules({ company_id: companyId, asset_id: level ?? undefined, search: ruleId, limit: 5 });
  return r.collection.find((x) => x.id === ruleId)?.mode ?? null;
}

async function assetOverridesSast() {
  const data = await gql.execute(`query($companyId: ID!, $assetIds: [ID!]) {
    scanConfigs(companyId: $companyId, pagination: { page: 1, perPage: 10 }, filters: { scanType: AST, assetIds: $assetIds }) {
      collection { overriddenModules branch { id } }
    }
  }`, { companyId, assetIds: [String(assetId)] });
  return data.scanConfigs.collection.some((c) => !c.branch && c.overriddenModules.includes('sast'));
}

const listed = await step(`get_ast_rules(${companyId})`, async () => {
  const r = await gql.get_ast_rules({ company_id: companyId, limit: 3 });
  console.log(`  summary ${JSON.stringify(r.summary)}; first: ${r.collection.map((x) => x.id).join(', ')}`);
  expect('sast_enabled is a boolean', typeof r.sast_enabled, 'boolean');
  return r;
});
if (!listed) process.exit(1);

await step('rules the scanner rejects are refused before any request', async () => {
  const base = { company_id: companyId, rule_id: ruleId, languages: ['python'], message: 'm', severity: 'low' };
  const cases = [
    ['unknown language', { languages: ['pyhton'], pattern: 'a(...)' }],
    ['two detection fields', { pattern: 'a(...)', pattern_regex: 'a' }],
    ['narrowing only', { pattern_not: 'a(...)' }],
    ['negation inside pattern_either', { pattern_either: [{ pattern: 'a' }, { 'pattern-not': 'b' }] }],
    ['metavariable-regex without regex', { patterns: [{ pattern: '$X' }, { 'metavariable-regex': { metavariable: '$X' } }] }],
    ['metavariable-name', { patterns: [{ pattern: '$X' }, { 'metavariable-name': { metavariable: '$X', module: 'os' } }] }],
    ['id with .rules.', { rule_id: 'mcp.rules.smoke', pattern: 'a(...)' }],
    ['id over 250 characters', { rule_id: 'a'.repeat(250), pattern: 'a(...)' }],
  ];
  for (const [label, fields] of cases) {
    try {
      await gql.create_ast_custom_rule({ ...base, ...fields });
      pending.rule = true; // should not happen: make sure it is cleaned up
      expect(`${label}: refused`, false, true);
    } catch (err) {
      expect(`${label}: status`, err.status, 400);
    }
  }
  const left = await gql.get_ast_rules({ company_id: companyId, search: 'mcp', custom: true });
  expect('nothing was created', left.collection.filter((x) => x.id === ruleId || x.id.includes('.rules.smoke')).length, 0);
});

if (assetId !== null && await assetOverridesSast()) {
  console.error(`\nAsset ${assetId} already has its own SAST settings; pick an asset that follows the company.`);
  process.exit(1);
}

const created = await step(`create_ast_custom_rule(${ruleId})`, async () => {
  const r = await gql.create_ast_custom_rule({
    company_id: companyId,
    rule_id: ruleId.slice('custom.'.length),
    languages: ['python'],
    message: 'MCP smoke test rule; safe to delete',
    severity: 'low',
    pattern: 'conviso_mcp_smoke_function_that_does_not_exist(...)',
    pattern_not: 'conviso_mcp_smoke_function_that_does_not_exist("safe")',
  });
  pending.rule = true;
  expect('created id', r.rule.id, ruleId);
  const definition = typeof r.rule.definition === 'string' ? JSON.parse(r.rule.definition) : r.rule.definition;
  console.log(`  definition: ${JSON.stringify(definition)}`);
  expect('narrowing folded into patterns', Array.isArray(definition?.patterns)
    && definition.patterns.some((x) => x['pattern-not']) && definition['pattern-not'] === undefined, true);
  expect('company mode', await modeOf(null), 'ENABLED');
  return r;
});
if (!created) {
  // The create may have gone through before the step failed.
  pending.rule = true;
  await cleanup();
  process.exit(1);
}

try {
  await step('unknown rule ids are rejected', async () => {
    try {
      await gql.set_ast_rules_mode({ company_id: companyId, rule_ids: [ruleId, `${ruleId}-missing`], mode: 'DISABLED' });
      expect('rejected', false, true);
    } catch (err) {
      expect('status', err.status, 404);
      expect('unknown ids', err.publicData?.unknown_rule_ids, [`${ruleId}-missing`]);
      expect('company mode unchanged', await modeOf(null), 'ENABLED');
    }
  });

  await step('set_ast_rules_mode DISABLED (company)', async () => {
    const r = await gql.set_ast_rules_mode({ company_id: companyId, rule_ids: [ruleId], mode: 'DISABLED' });
    expect('changed', r.changed, [ruleId]);
    expect('company mode', await modeOf(null), 'DISABLED');
    const again = await gql.set_ast_rules_mode({ company_id: companyId, rule_ids: [ruleId], mode: 'DISABLED' });
    expect('second call unchanged', again.unchanged, [ruleId]);
  });

  if (assetId !== null) {
    await step(`set_ast_rules_mode DISABLED (asset ${assetId}), then ENABLED at company level`, async () => {
      expect('asset follows company', await modeOf(assetId), 'DISABLED');
      pending.assetSast = true;
      await gql.set_ast_rules_mode({ company_id: companyId, asset_id: assetId, rule_ids: [ruleId], mode: 'DISABLED' });
      await gql.set_ast_rules_mode({ company_id: companyId, rule_ids: [ruleId], mode: 'ENABLED' });
      expect('company mode', await modeOf(null), 'ENABLED');
      expect('asset keeps its own mode', await modeOf(assetId), 'DISABLED');
      const r = await gql.get_ast_rules({ company_id: companyId, asset_id: assetId, search: ruleId });
      expect('company_mode shown on the asset', r.collection[0]?.company_mode, 'ENABLED');
    });
  }

  await step('set_ast_rules_mode DISABLED (company) again, before deleting', async () => {
    await gql.set_ast_rules_mode({ company_id: companyId, rule_ids: [ruleId], mode: 'DISABLED' });
    expect('company mode', await modeOf(null), 'DISABLED');
  });

  await step(`delete_ast_custom_rule(${ruleId})`, async () => {
    const r = await gql.delete_ast_custom_rule({ company_id: companyId, rule_id: ruleId });
    pending.rule = false;
    console.log(`  ${JSON.stringify(r)}`);
    expect('deleted', r.deleted, true);
    expect('nothing left uncleared', r.not_cleared ?? null, null);
    expect('cleared at company level', (r.cleared_after_delete || []).some((x) => x.level === 'company'), true);
    if (assetId !== null) {
      expect('cleared on the asset', (r.cleared_after_delete || []).some((x) => x.asset_id === assetId), true);
    }
    const left = await gql.get_ast_rules({ company_id: companyId, search: ruleId });
    expect('gone from the catalog', left.metadata.totalCount, 0);
  });

  await step('no disabled entry is left behind', async () => {
    const levels = assetId === null ? [null] : [null, assetId];
    for (const level of levels) {
      const data = await gql.execute(`query($companyId: ID!, $assetId: ID) {
        astConfig(companyId: $companyId, assetId: $assetId, includeCustomRules: true) { config }
      }`, { companyId, assetId: level });
      const config = typeof data.astConfig.config === 'string' ? JSON.parse(data.astConfig.config) : data.astConfig.config;
      const entry = (config?.sast?.policy?.rules || []).find((x) => x.id === ruleId);
      // Entries in report mode left by a deleted rule do not show up; a disabled one would.
      expect(`${level === null ? 'company' : `asset ${level}`} entry`, entry?.mode ?? null, null);
    }
  });

  if (assetId !== null) {
    await step(`restore asset ${assetId} to the company SAST settings`, async () => {
      expect('errors', await restoreAssetSast(), []);
      expect('asset overrides SAST', await assetOverridesSast(), false);
    });
  }
} catch (err) {
  failures += 1;
  console.log(`\n✗ unexpected error: ${err.publicMessage || err.message}`);
} finally {
  await cleanup();
}

console.log(failures ? `\n${failures} failure(s)` : '\nAll steps passed');
process.exit(failures ? 1 : 0);
