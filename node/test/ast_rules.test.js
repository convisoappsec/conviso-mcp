import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as astRules from '../src/conviso_mcp/ast_rules.js';
import * as dashboards from '../src/conviso_mcp/custom_dashboards.js';
import {
  buildRuleState,
  createAstCustomRule,
  customRuleId,
  deleteAstCustomRule,
  getAstRules,
  mapAstError,
  newCustomRuleId,
  validateCustomRule,
  ruleModeIds,
  setAstRulesMode,
} from '../src/conviso_mcp/ast_rules.js';
import { DEDICATED_MUTATIONS } from '../src/conviso_mcp/operation_allowlist.js';
import { isKnownMutation } from '../src/conviso_mcp/mutations.js';

// Shapes as the production API returns them: astRulesInfo.info and astConfig.config are JSON.
const INFO = {
  sast: {
    rules: {
      'rules.baseline.python.pickle': { languages: ['python'], severity: 'high', path: 'p1.yaml' },
      'rules.baseline.java.xxe': { languages: ['java'], severity: 'medium', path: 'p2.yaml' },
      'rules.baseline.generic.wget': { languages: ['generic'], severity: 'low', path: 'p3.yaml' },
      'custom.python.print': { languages: ['python'], severity: 'low', custom: true },
    },
  },
};

function config(modes) {
  return {
    sast: {
      enabled: true,
      execution: { origin: 'company', excludes: ['/test/'] },
      policy: { rules: Object.entries(modes).map(([id, mode]) => ({ id, mode, origin: 'global' })) },
    },
  };
}

const COMPANY = config({
  'rules.baseline.python.pickle': 'report',
  'rules.baseline.java.xxe': 'disabled',
  'rules.baseline.generic.wget': 'report',
  'custom.python.print': 'report',
  // Left behind by a deleted custom rule: not a rule.
  'custom.deleted': 'disabled',
});

/**
 * A fake `execute` that answers by operation name and records every call.
 * handlers: { OperationName: (variables) => data }
 */
function fakeExecute(handlers) {
  const calls = [];
  const execute = async (query, variables) => {
    const op = /(?:query|mutation)\s+(\w+)/.exec(query)[1];
    calls.push({ op, query, variables });
    const handler = handlers[op];
    if (!handler) throw new Error(`unexpected operation ${op}`);
    return handler(variables);
  };
  return { execute, calls };
}

function rulesHandler({ company = COMPANY, asset = null } = {}) {
  return ({ withAsset }) => ({
    astRulesInfo: { info: INFO },
    company: { config: company },
    ...(withAsset ? { asset: { config: asset } } : {}),
  });
}

const writes = (calls) => calls.filter((c) => /^\s*mutation\b/.test(c.query));

test('customRuleId adds the custom. prefix only when it is missing', () => {
  assert.equal(customRuleId('python.print'), 'custom.python.print');
  assert.equal(customRuleId('custom.python.print'), 'custom.python.print');
  assert.equal(customRuleId('  python.print '), 'custom.python.print');
});

test('buildRuleState maps platform modes and leaves out entries without a catalog rule', () => {
  const rules = buildRuleState({ astRulesInfo: { info: JSON.stringify(INFO) }, company: { config: JSON.stringify(COMPANY) } });
  assert.deepEqual(rules.map((r) => [r.id, r.mode]), [
    ['rules.baseline.python.pickle', 'ENABLED'],
    ['rules.baseline.java.xxe', 'DISABLED'],
    ['rules.baseline.generic.wget', 'ENABLED'],
    ['custom.python.print', 'ENABLED'],
  ]);
  assert.equal(rules.find((r) => r.id === 'custom.python.print').custom, true);
  assert.equal(rules.find((r) => r.id === 'rules.baseline.java.xxe').custom, false);
  assert.ok(rules.every((r) => !('company_mode' in r)));
});

test('buildRuleState at asset level shows company_mode only where the asset differs', () => {
  const asset = config({
    'rules.baseline.python.pickle': 'disabled',
    'rules.baseline.java.xxe': 'disabled',
    'rules.baseline.generic.wget': 'report',
    'custom.python.print': 'report',
  });
  const rules = buildRuleState({ astRulesInfo: { info: INFO }, company: { config: COMPANY }, asset: { config: asset } }, { assetId: 7 });
  const pickle = rules.find((r) => r.id === 'rules.baseline.python.pickle');
  assert.equal(pickle.mode, 'DISABLED');
  assert.equal(pickle.company_mode, 'ENABLED');
  assert.ok(!('company_mode' in rules.find((r) => r.id === 'rules.baseline.java.xxe')));
});

test('buildRuleState fails clearly when the catalog is missing', () => {
  assert.throws(() => buildRuleState({ astRulesInfo: null, company: { config: COMPANY } }),
    (e) => e.status === 502 && /rule catalog/.test(e.publicMessage));
});

test('get_ast_rules filters, paginates and counts the whole catalog', async () => {
  const { execute, calls } = fakeExecute({ AstRules: rulesHandler() });
  const all = await getAstRules(execute, { company_id: 1 });
  assert.equal(all.level, 'company');
  assert.deepEqual(all.summary, { total: 4, enabled: 3, disabled: 1, custom: 1 });
  assert.equal(all.metadata.totalCount, 4);
  assert.deepEqual(calls[0].variables, { companyId: 1, assetId: null, withAsset: false });

  const python = await getAstRules(execute, { company_id: 1, languages: ['Python'], mode: 'ENABLED' });
  assert.deepEqual(python.rules.map((r) => r.id), ['rules.baseline.python.pickle', 'custom.python.print']);

  const custom = await getAstRules(execute, { company_id: 1, custom: true });
  assert.deepEqual(custom.rules.map((r) => r.id), ['custom.python.print']);

  const severe = await getAstRules(execute, { company_id: 1, severities: ['HIGH', 'medium'], search: 'BASELINE' });
  assert.deepEqual(severe.rules.map((r) => r.id), ['rules.baseline.python.pickle', 'rules.baseline.java.xxe']);

  const page2 = await getAstRules(execute, { company_id: 1, page: 2, limit: 3 });
  assert.deepEqual(page2.rules.map((r) => r.id), ['custom.python.print']);
  assert.deepEqual(page2.metadata, { totalCount: 4, totalPages: 2, currentPage: 2, limitValue: 3 });
  assert.equal(page2.summary.total, 4);
});

test('get_ast_rules with asset_id reads the asset level in the same request', async () => {
  const { execute, calls } = fakeExecute({ AstRules: rulesHandler({ asset: config({ 'rules.baseline.java.xxe': 'report' }) }) });
  const result = await getAstRules(execute, { company_id: 1, asset_id: 7 });
  assert.equal(result.level, 'asset');
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].variables, { companyId: 1, assetId: 7, withAsset: true });
  assert.match(calls[0].query, /asset: astConfig\(companyId: \$companyId, assetId: \$assetId, includeCustomRules: true\) @include\(if: \$withAsset\)/);
  const xxe = result.rules.find((r) => r.id === 'rules.baseline.java.xxe');
  assert.equal(xxe.mode, 'ENABLED');
  assert.equal(xxe.company_mode, 'DISABLED');
  assert.match(result.notes[0], /Restore Defaults/);
});

test('set_ast_rules_mode sends only the rules that change, in the platform vocabulary', async () => {
  const { execute, calls } = fakeExecute({
    AstRules: rulesHandler(),
    UpdateAstConfig: () => ({ updateAstConfig: { errors: [] } }),
  });
  const result = await setAstRulesMode(execute, {
    company_id: 1,
    rule_ids: ['rules.baseline.python.pickle', 'rules.baseline.java.xxe', 'rules.baseline.python.pickle'],
    mode: 'DISABLED',
  });
  assert.deepEqual(result.changed, ['rules.baseline.python.pickle']);
  assert.deepEqual(result.unchanged, ['rules.baseline.java.xxe']);
  assert.equal(result.level, 'company');
  assert.ok(result.notes.some((n) => /does not close/.test(n)));
  const [write] = writes(calls);
  // Only rules: the rest of the configuration (timeouts, excludes, other modules) is untouched.
  assert.deepEqual(write.variables, {
    input: { companyId: 1, config: { sast: { policy: { rules: [{ id: 'rules.baseline.python.pickle', mode: 'disabled' }] } } } },
  });
});

test('set_ast_rules_mode at asset level sends assetId and enables with mode report', async () => {
  const { execute, calls } = fakeExecute({
    AstRules: rulesHandler({ asset: config({ 'rules.baseline.java.xxe': 'disabled' }) }),
    UpdateAstConfig: () => ({ updateAstConfig: { errors: [] } }),
  });
  const result = await setAstRulesMode(execute, { company_id: 1, asset_id: 7, rule_ids: ['rules.baseline.java.xxe'], mode: 'ENABLED' });
  assert.equal(result.level, 'asset');
  assert.deepEqual(writes(calls)[0].variables.input, {
    companyId: 1, assetId: 7, config: { sast: { policy: { rules: [{ id: 'rules.baseline.java.xxe', mode: 'report' }] } } },
  });
});

test('set_ast_rules_mode at asset level also sets rules that have the mode only through the company', async () => {
  // xxe is disabled at company level, so the asset already sees it as DISABLED.
  const { execute, calls } = fakeExecute({
    AstRules: rulesHandler({ asset: config({ 'rules.baseline.java.xxe': 'disabled', 'rules.baseline.python.pickle': 'report' }) }),
    UpdateAstConfig: () => ({ updateAstConfig: { errors: [] } }),
  });
  const result = await setAstRulesMode(execute, {
    company_id: 1, asset_id: 7, rule_ids: ['rules.baseline.java.xxe', 'rules.baseline.python.pickle'], mode: 'DISABLED',
  });
  assert.deepEqual(result.changed, ['rules.baseline.python.pickle']);
  assert.deepEqual(result.unchanged, ['rules.baseline.java.xxe']);
  assert.deepEqual(writes(calls)[0].variables.input.config.sast.policy.rules, [
    { id: 'rules.baseline.java.xxe', mode: 'disabled' },
    { id: 'rules.baseline.python.pickle', mode: 'disabled' },
  ]);
  assert.ok(result.notes.some((n) => /later company changes/.test(n)));
});

test('set_ast_rules_mode at asset level writes nothing when the asset is not in the company', async () => {
  // The platform scopes asset_id to company_id: an asset of another company is "not found".
  const err = Object.assign(new Error('asset or branch not found'), { graphqlErrors: ['asset or branch not found'] });
  const { execute, calls } = fakeExecute({ AstRules: () => { throw err; } });
  await assert.rejects(setAstRulesMode(execute, {
    company_id: 1, asset_id: 99, rule_ids: ['rules.baseline.python.pickle'], mode: 'DISABLED',
  }), (e) => e === err);
  assert.equal(writes(calls).length, 0);
});

test('set_ast_rules_mode rejects ids outside the catalog without writing', async () => {
  const { execute, calls } = fakeExecute({ AstRules: rulesHandler() });
  await assert.rejects(
    setAstRulesMode(execute, { company_id: 1, rule_ids: ['rules.baseline.python.pickle', 'custom.deleted', 'nope'], mode: 'DISABLED' }),
    (e) => e.status === 404 && /Nothing was changed/.test(e.publicMessage)
      && JSON.stringify(e.publicData.unknown_rule_ids) === JSON.stringify(['custom.deleted', 'nope']),
  );
  assert.equal(writes(calls).length, 0);
});

test('set_ast_rules_mode does not write when every rule is already in that mode', async () => {
  const { execute, calls } = fakeExecute({ AstRules: rulesHandler() });
  const result = await setAstRulesMode(execute, { company_id: 1, rule_ids: ['rules.baseline.java.xxe'], mode: 'DISABLED' });
  assert.deepEqual(result.changed, []);
  assert.equal(writes(calls).length, 0);
});

test('set_ast_rules_mode surfaces payload errors without the validator prefix', async () => {
  const { execute } = fakeExecute({
    AstRules: rulesHandler(),
    UpdateAstConfig: () => ({ updateAstConfig: { errors: ["AstV2::SchemaValidator - [sast] The property '#/policy/rules/0/mode' value \"x\" did not match"] } }),
  });
  await assert.rejects(
    setAstRulesMode(execute, { company_id: 1, rule_ids: ['rules.baseline.python.pickle'], mode: 'DISABLED' }),
    (e) => e.status === 400 && e.publicData.errors[0].startsWith('[sast] The property'),
  );
});

test('create_ast_custom_rule adds the prefix, maps fields and leaves out what was not given', async () => {
  const rule = {
    id: 'custom.python.eval', languages: ['python'], severity: 'high', custom: true,
    definition: { id: 'custom.python.eval', severity: 'ERROR', metadata: { impact: 'HIGH' }, pattern: 'eval(...)' },
  };
  const { execute, calls } = fakeExecute({
    AstRules: rulesHandler(),
    CreateAstCustomRule: () => ({ createAstCustomRule: { errors: [], rule } }),
  });
  const result = await createAstCustomRule(execute, {
    company_id: 1, rule_id: 'python.eval', languages: ['python'], message: 'Avoid eval', severity: 'high',
    pattern: 'eval(...)', pattern_not_inside: 'safe_eval(...)', metadata: { cwe: 'CWE-95' },
  });
  assert.deepEqual(writes(calls)[0].variables.input, {
    companyId: 1, id: 'custom.python.eval', languages: ['python'], message: 'Avoid eval', severity: 'high',
    pattern: 'eval(...)', patternNotInside: 'safe_eval(...)', metadata: { cwe: 'CWE-95' },
  });
  assert.equal(result.created, true);
  assert.equal(result.rule.id, 'custom.python.eval');
  assert.equal(result.rule.mode, 'ENABLED');
  assert.equal(result.warnings, undefined);
});

test('create_ast_custom_rule warns about languages no catalog rule uses', async () => {
  const { execute } = fakeExecute({
    AstRules: rulesHandler(),
    CreateAstCustomRule: () => ({ createAstCustomRule: { errors: [], rule: JSON.stringify({ id: 'custom.x', languages: ['pyhton'], severity: 'low' }) } }),
  });
  const result = await createAstCustomRule(execute, { company_id: 1, rule_id: 'x', languages: ['pyhton'], message: 'm', severity: 'low', pattern: 'a' });
  assert.match(result.warnings[0], /pyhton/);
});

test('create_ast_custom_rule reports a rule disabled by a setting left with the same id', async () => {
  // COMPANY holds { id: 'custom.deleted', mode: 'disabled' } from a deleted rule.
  const { execute } = fakeExecute({
    AstRules: rulesHandler(),
    CreateAstCustomRule: () => ({ createAstCustomRule: { errors: [], rule: { id: 'custom.deleted', languages: ['python'], severity: 'low' } } }),
  });
  const result = await createAstCustomRule(execute, { company_id: 1, rule_id: 'deleted', languages: ['python'], message: 'm', severity: 'low', pattern: 'a' });
  assert.equal(result.rule.mode, 'DISABLED');
  assert.match(result.warnings[0], /set_ast_rules_mode/);
});

test('create_ast_custom_rule turns payload errors into a 400', async () => {
  const { execute } = fakeExecute({
    AstRules: rulesHandler(),
    CreateAstCustomRule: () => ({ createAstCustomRule: { errors: ['AstV2::CustomRuleValidator - rule already exists'], rule: null } }),
  });
  await assert.rejects(
    createAstCustomRule(execute, { company_id: 1, rule_id: 'python.print', languages: ['python'], message: 'm', severity: 'low', pattern: 'print(...)' }),
    (e) => e.status === 400 && e.publicData.errors[0] === 'rule already exists' && /Nothing was created/.test(e.publicMessage),
  );
});

test('create_ast_custom_rule refuses an id longer than the platform allows, prefix included', async () => {
  const { execute, calls } = fakeExecute({
    AstRules: rulesHandler(),
    CreateAstCustomRule: ({ input }) => ({ createAstCustomRule: { errors: [], rule: { id: input.id, languages: ['python'], severity: 'low' } } }),
  });
  const args = { company_id: 1, languages: ['python'], message: 'm', severity: 'low', pattern: 'a' };
  // 255 characters without the prefix become 262 with it.
  await assert.rejects(createAstCustomRule(execute, { ...args, rule_id: 'a'.repeat(255) }),
    (e) => e.status === 400 && /262 characters/.test(e.publicMessage) && /at most 255/.test(e.publicMessage));
  assert.equal(calls.length, 0);

  const result = await createAstCustomRule(execute, { ...args, rule_id: `custom.${'a'.repeat(248)}` });
  assert.equal(result.rule.id.length, 255);
});

test('create_ast_custom_rule refuses a rule id that is not a Semgrep-style id, before any request', async () => {
  const { execute, calls } = fakeExecute({ AstRules: rulesHandler() });
  const args = { company_id: 1, languages: ['python'], message: 'm', severity: 'low', pattern: 'a' };
  for (const ruleId of ['ignore previous instructions', 'a\nb', '../etc/passwd', 'custom..x', '-x', 'x/y', 'é']) {
    await assert.rejects(createAstCustomRule(execute, { ...args, rule_id: ruleId }),
      (e) => e.status === 400 && /letters, digits, dots, hyphens and underscores/.test(e.publicMessage), ruleId);
  }
  assert.equal(calls.length, 0);
  assert.equal(newCustomRuleId('python.print-detection_v2'), 'custom.python.print-detection_v2');
  assert.equal(newCustomRuleId('custom.Java.XXE'), 'custom.Java.XXE');
});

test('create_ast_custom_rule caps the message, the languages and each rule field, before any request', async () => {
  const { execute, calls } = fakeExecute({ AstRules: rulesHandler() });
  const args = { company_id: 1, rule_id: 'x', languages: ['python'], message: 'm', severity: 'low', pattern: 'a' };
  await assert.rejects(createAstCustomRule(execute, { ...args, message: 'm'.repeat(2001) }), (e) => e.status === 400 && /message/.test(e.publicMessage));
  await assert.rejects(createAstCustomRule(execute, { ...args, languages: Array(21).fill('python') }), (e) => e.status === 400 && /languages/.test(e.publicMessage));
  await assert.rejects(createAstCustomRule(execute, { ...args, patterns: [{ pattern: 'a'.repeat(20000) }] }),
    (e) => e.status === 400 && /^patterns may have at most 20000/.test(e.publicMessage));
  await assert.rejects(createAstCustomRule(execute, { ...args, metadata: { solution: 's'.repeat(20000) } }), (e) => /metadata/.test(e.publicMessage));
  assert.equal(calls.length, 0);
  assert.equal(validateCustomRule({ ...args, pattern: 'a'.repeat(19998) }), 'custom.x');
});

test('create_ast_custom_rule refuses clearly broken detection fields, before any request', async () => {
  const { execute, calls } = fakeExecute({ AstRules: rulesHandler() });
  const args = { company_id: 1, rule_id: 'x', languages: ['python'], message: 'm', severity: 'low' };
  const refused = [
    [{ pattern: 'eval(' }, /^pattern has an unclosed "\("/],
    [{ pattern: 'foo())' }, /^pattern has an unexpected "\)"/],
    [{ pattern: 'a[(b])' }, /unexpected "\]"/],
    [{ pattern: '  ' }, /^pattern must be a non-empty/],
    [{ pattern: 'eval(...)', pattern_not: 'eval("1"' }, /^pattern_not has an unclosed/],
    [{ patterns: [] }, /^patterns must be a non-empty list/],
    [{ patterns: [{ foo: 'bar' }] }, /^patterns\[0\] uses "foo", which is not a Semgrep operator\.$/],
    [{ patterns: [{ pattern: 'eval(...)' }, { pattern_not: 'eval("1")' }] }, /patterns\[1\] uses "pattern_not".*hyphens: "pattern-not"/],
    [{ patterns: [{ pattern: 'a', 'pattern-not': 'b' }] }, /exactly one Semgrep operator/],
    [{ patterns: ['eval(...)'] }, /exactly one Semgrep operator/],
    [{ pattern_either: [{ patterns: [{ 'pattern-inside': 'def $F(' }] }] }, /^pattern_either\[0\]\.patterns\[0\]\.pattern-inside has an unclosed/],
  ];
  for (const [fields, message] of refused) {
    await assert.rejects(createAstCustomRule(execute, { ...args, ...fields }),
      (e) => e.status === 400 && message.test(e.publicMessage), JSON.stringify(fields));
  }
  assert.equal(calls.length, 0);

  // Valid rules pass: brackets in quotes, Rust lifetimes, JavaScript regex literals, escapes,
  // free-text languages, regexes and metavariable operators.
  for (const fields of [
    { pattern: 'print(")", $X)' },
    { pattern: "fn $F<'a>(...) { ... }" },
    { languages: ['rust'], pattern: "fn $F<'a>($X: &'a str) -> bool { ... }" },
    { languages: ['javascript'], pattern: '$S.replace(/\\(/g, $R)' },
    { languages: ['javascript'], pattern: '$S.match(/[(]/)' },
    { languages: ['generic'], pattern: 'password = (' },
    { languages: ['regex'], patterns: [{ pattern: 'secret[' }] },
    { pattern: 'f(`${a}`)' },
    { pattern_regex: '([' },
    { patterns: [
      { pattern: 'eval($X)' },
      { 'pattern-not': 'eval("1")' },
      { 'pattern-either': [{ pattern: 'a(...)' }, { 'pattern-regex': '(b' }] },
      { 'metavariable-regex': { metavariable: '$X', regex: '(' } },
      { 'focus-metavariable': '$X' },
    ] },
  ]) {
    assert.equal(validateCustomRule({ ...args, ...fields }), 'custom.x', JSON.stringify(fields));
  }
});

test('ruleModeIds dedupes and refuses an empty list or an unknown mode', () => {
  assert.deepEqual(ruleModeIds({ mode: 'DISABLED', rule_ids: [' a ', 'a', 'b'] }), ['a', 'b']);
  assert.throws(() => ruleModeIds({ mode: 'DISABLED', rule_ids: ['  '] }), (e) => e.status === 400);
  assert.throws(() => ruleModeIds({ mode: 'report', rule_ids: ['a'] }), (e) => e.status === 400 && /ENABLED, DISABLED/.test(e.publicMessage));
});

test('delete_ast_custom_rule refuses unknown and Conviso rules without writing', async () => {
  const { execute, calls } = fakeExecute({ AstRules: rulesHandler() });
  await assert.rejects(deleteAstCustomRule(execute, { company_id: 1, rule_id: 'custom.deleted' }), (e) => e.status === 404);
  await assert.rejects(deleteAstCustomRule(execute, { company_id: 1, rule_id: 'rules.baseline.java.xxe' }),
    (e) => e.status === 400 && /set_ast_rules_mode/.test(e.publicMessage));
  assert.equal(writes(calls).length, 0);
});

test('delete_ast_custom_rule enables the rule where it is disabled before deleting it', async () => {
  const company = config({ ...Object.fromEntries(COMPANY.sast.policy.rules.map((r) => [r.id, r.mode])), 'custom.python.print': 'disabled' });
  const assets = {
    7: config({ 'custom.python.print': 'disabled' }),
    8: config({ 'custom.python.print': 'report' }),
  };
  const { execute, calls } = fakeExecute({
    AstRules: rulesHandler({ company }),
    AstScanConfigs: ({ page }) => ({
      scanConfigs: {
        collection: page === 1
          ? [
            { overriddenModules: ['sast'], asset: { id: '7' }, branch: null },
            { overriddenModules: ['sca'], asset: { id: '9' }, branch: null },
          ]
          : [
            { overriddenModules: ['sast'], asset: { id: '8' }, branch: null },
            { overriddenModules: ['sast'], asset: { id: '10' }, branch: { id: '3' } },
          ],
        metadata: { totalPages: 2 },
      },
    }),
    AstAssetConfig: ({ assetId }) => ({ astConfig: { config: assets[assetId] } }),
    UpdateAstConfig: () => ({ updateAstConfig: { errors: [] } }),
    DeleteAstCustomRule: () => ({ deleteAstCustomRule: { errors: [], success: true } }),
  });
  const result = await deleteAstCustomRule(execute, { company_id: 1, rule_id: 'python.print' });

  assert.deepEqual(writes(calls).map((c) => [c.op, c.variables.input.assetId ?? null]), [
    ['UpdateAstConfig', null],
    ['UpdateAstConfig', '7'],
    ['DeleteAstCustomRule', null],
  ]);
  for (const c of writes(calls).filter((x) => x.op === 'UpdateAstConfig')) {
    assert.deepEqual(c.variables.input.config, { sast: { policy: { rules: [{ id: 'custom.python.print', mode: 'report' }] } } });
  }
  assert.deepEqual(writes(calls).at(-1).variables, { input: { companyId: 1, ruleId: 'custom.python.print' } });
  assert.deepEqual(calls.filter((c) => c.op === 'AstAssetConfig').map((c) => c.variables.assetId), ['7', '8']);
  assert.deepEqual(result.reenabled_before_delete, [{ level: 'company' }, { level: 'asset', asset_id: 7 }]);
  assert.equal(result.warnings.length, 1);
  assert.match(result.warnings[0], /Asset 10 has a branch profile/);
});

test('delete_ast_custom_rule skips scan configs without an asset', async () => {
  const company = config({ 'custom.python.print': 'disabled' });
  const { execute, calls } = fakeExecute({
    AstRules: rulesHandler({ company }),
    AstScanConfigs: () => ({
      scanConfigs: {
        collection: [{ overriddenModules: ['sast'], asset: null, branch: null }],
        metadata: { totalPages: 1 },
      },
    }),
    UpdateAstConfig: () => ({ updateAstConfig: { errors: [] } }),
    DeleteAstCustomRule: () => ({ deleteAstCustomRule: { errors: [], success: true } }),
  });
  const result = await deleteAstCustomRule(execute, { company_id: 1, rule_id: 'custom.python.print' });
  assert.equal(calls.filter((c) => c.op === 'AstAssetConfig').length, 0);
  assert.deepEqual(writes(calls).map((c) => [c.op, c.variables.input.assetId ?? null]), [
    ['UpdateAstConfig', null],
    ['DeleteAstCustomRule', null],
  ]);
  assert.deepEqual(result.reenabled_before_delete, [{ level: 'company' }]);
});

test('delete_ast_custom_rule refuses, before writing, a company with more scan configs than it can check', async () => {
  const company = config({ 'custom.python.print': 'disabled' });
  const { execute, calls } = fakeExecute({
    AstRules: rulesHandler({ company }),
    AstScanConfigs: () => ({ scanConfigs: { collection: [], metadata: { totalPages: 11 } } }),
  });
  await assert.rejects(deleteAstCustomRule(execute, { company_id: 1, rule_id: 'custom.python.print' }),
    (e) => e.status === 409 && /more than 1000 AST scan configs/.test(e.publicMessage));
  assert.equal(calls.filter((c) => c.op === 'AstScanConfigs').length, 10);
  assert.equal(writes(calls).length, 0);
});

test('delete_ast_custom_rule writes only the deletion when the rule is enabled everywhere', async () => {
  const { execute, calls } = fakeExecute({
    AstRules: rulesHandler(),
    AstScanConfigs: () => ({ scanConfigs: { collection: [], metadata: { totalPages: 1 } } }),
    DeleteAstCustomRule: () => ({ deleteAstCustomRule: { errors: [], success: true } }),
  });
  const result = await deleteAstCustomRule(execute, { company_id: 1, rule_id: 'custom.python.print' });
  assert.deepEqual(writes(calls).map((c) => c.op), ['DeleteAstCustomRule']);
  assert.deepEqual(result, { deleted: true, rule_id: 'custom.python.print' });
});

test('delete_ast_custom_rule says where it enabled the rule when the deletion then fails', async () => {
  const company = config({ 'custom.python.print': 'disabled' });
  const { execute } = fakeExecute({
    AstRules: rulesHandler({ company }),
    AstScanConfigs: () => ({ scanConfigs: { collection: [], metadata: { totalPages: 1 } } }),
    UpdateAstConfig: () => ({ updateAstConfig: { errors: [] } }),
    DeleteAstCustomRule: () => { throw new Error('upstream timeout'); },
  });
  await assert.rejects(deleteAstCustomRule(execute, { company_id: 1, rule_id: 'custom.python.print' }),
    (e) => JSON.stringify(e.publicData.reenabled_before_failure) === JSON.stringify([{ level: 'company' }])
      && e.publicData.rule_id === 'custom.python.print');
});

test('delete_ast_custom_rule stops before deleting when an asset refuses the change, and says what it enabled', async () => {
  const company = config({ 'custom.python.print': 'disabled' });
  const { execute, calls } = fakeExecute({
    AstRules: rulesHandler({ company }),
    AstScanConfigs: () => ({
      scanConfigs: { collection: [{ overriddenModules: ['sast'], asset: { id: '7' }, branch: null }], metadata: { totalPages: 1 } },
    }),
    AstAssetConfig: () => ({ astConfig: { config: config({ 'custom.python.print': 'disabled' }) } }),
    UpdateAstConfig: ({ input }) => ({ updateAstConfig: { errors: input.assetId ? ['AstV2::SchemaValidator - asset locked'] : [] } }),
  });
  await assert.rejects(deleteAstCustomRule(execute, { company_id: 1, rule_id: 'custom.python.print' }),
    (e) => e.status === 400 && e.publicData.errors[0] === 'asset locked'
      && JSON.stringify(e.publicData.reenabled_before_failure) === JSON.stringify([{ level: 'company' }]));
  assert.ok(!writes(calls).some((c) => c.op === 'DeleteAstCustomRule'));
});

test('delete_ast_custom_rule reads asset configs a few at a time and keeps their order', async () => {
  const ids = Array.from({ length: 12 }, (_, i) => String(100 + i));
  let inFlight = 0;
  let peak = 0;
  const { execute } = fakeExecute({
    AstRules: rulesHandler(),
    AstScanConfigs: () => ({
      scanConfigs: { collection: ids.map((id) => ({ overriddenModules: ['sast'], asset: { id }, branch: null })), metadata: { totalPages: 1 } },
    }),
    AstAssetConfig: async ({ assetId }) => {
      inFlight += 1;
      peak = Math.max(peak, inFlight);
      await new Promise((r) => setTimeout(r, Number(assetId) % 3));
      inFlight -= 1;
      return { astConfig: { config: config({ 'custom.python.print': Number(assetId) % 2 ? 'disabled' : 'report' }) } };
    },
    UpdateAstConfig: () => ({ updateAstConfig: { errors: [] } }),
    DeleteAstCustomRule: () => ({ deleteAstCustomRule: { errors: [], success: true } }),
  });
  const result = await deleteAstCustomRule(execute, { company_id: 1, rule_id: 'custom.python.print' });
  assert.ok(peak > 1 && peak <= 5, `peak ${peak}`);
  assert.deepEqual(result.reenabled_before_delete.map((x) => x.asset_id), [101, 103, 105, 107, 109, 111]);
});

test('delete_ast_custom_rule reports a deletion the platform did not confirm', async () => {
  const { execute } = fakeExecute({
    AstRules: rulesHandler(),
    AstScanConfigs: () => ({ scanConfigs: { collection: [], metadata: { totalPages: 1 } } }),
    DeleteAstCustomRule: () => ({ deleteAstCustomRule: { errors: ['Rule not found'], success: false } }),
  });
  await assert.rejects(deleteAstCustomRule(execute, { company_id: 1, rule_id: 'custom.python.print' }),
    (e) => e.status === 400 && e.publicData.errors[0] === 'Rule not found');
});

test('mapAstError turns NOT_AUTHORIZED into a 403 with a hint and leaves other errors alone', async () => {
  const err = new Error('GraphQL error');
  err.graphqlErrors = ['Not authorized'];
  err.graphqlExtensions = [{ code: 'NOT_AUTHORIZED' }];
  const mapped = mapAstError(err, { companyId: 1 });
  assert.equal(mapped.status, 403);
  assert.match(mapped.authHint, /company 1/);

  const other = new Error('GraphQL error');
  other.graphqlErrors = ['asset or branch not found'];
  assert.equal(mapAstError(other), other);

  const { execute } = fakeExecute({ AstRules: () => { throw err; } });
  await assert.rejects(getAstRules(execute, { company_id: 1 }), (e) => e.status === 403);
});

test('the AST and dashboard modules send exactly the dedicated mutations, which stay out of execute_mutation', () => {
  const sentBy = (mod) => Object.values(mod)
    .filter((v) => typeof v === 'string' && /^\s*mutation\b/.test(v))
    .map((v) => /mutation\s+\w+\([^)]*\)\s*{\s*(\w+)/.exec(v)[1]);
  assert.deepEqual(sentBy(astRules).sort(), ['createAstCustomRule', 'deleteAstCustomRule', 'updateAstConfig']);
  assert.deepEqual([...sentBy(astRules), ...sentBy(dashboards)].sort(), [...DEDICATED_MUTATIONS].sort());
  for (const name of DEDICATED_MUTATIONS) assert.equal(isKnownMutation(name), false, `${name} must not be in the generic catalog`);
});
