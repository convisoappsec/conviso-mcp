import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const SERVER = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'conviso_mcp', 'server.js');

// Spawns the real server over stdio and performs the MCP handshake — the failure mode unit
// tests can't catch (broken imports, bad tool registration, JSON catalog loading).
function handshake() {
  return new Promise((resolveP, rejectP) => {
    const child = spawn(process.execPath, [SERVER], {
      env: { ...process.env, CONVISO_API_KEY: 'test-key-not-real' },
      stdio: ['pipe', 'pipe', 'ignore'],
    });
    const timer = setTimeout(() => {
      child.kill();
      rejectP(new Error('handshake timeout'));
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
            resolveP(m.result.tools);
          }
        } catch { /* partial line */ }
      }
    });
    child.on('error', (e) => { clearTimeout(timer); rejectP(e); });
    child.on('exit', (code) => {
      if (code && code !== 0 && code !== 143) {
        clearTimeout(timer);
        rejectP(new Error(`server exited with code ${code}`));
      }
    });

    child.stdin.write(JSON.stringify({
      jsonrpc: '2.0', id: 0, method: 'initialize',
      params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 't', version: '1' } },
    }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }) + '\n');
  });
}

test('server boots on stdio and lists all tools', async () => {
  const tools = await handshake();
  const names = tools.map((t) => t.name);

  assert.equal(names.length, 57, `expected 57 tools, got ${names.length}: ${names.join(',')}`);
  for (const required of ['get_companies', 'get_company_id_from_object', 'get_issues', 'list_mutations', 'describe_mutation', 'execute_mutation', 'run_dast', 'get_tickets', 'get_project_types', 'get_project_requirement_activities', 'get_activity_attachments', 'read_activity_attachment', 'get_object_timeline', 'get_custom_dashboard_catalog', 'get_custom_dashboards', 'get_custom_dashboard', 'create_custom_dashboard', 'update_custom_dashboard', 'get_users', 'get_ast_rules', 'set_ast_rules_mode', 'create_ast_custom_rule', 'delete_ast_custom_rule']) {
    assert.ok(names.includes(required), `missing tool ${required}`);
  }
  // Consolidated away in v0.6.0 — must not resurface.
  assert.ok(!names.includes('get_issues_by_project_id'));
  assert.ok(!names.includes('get_issues_by_asset_id'));

  // Every tool carries annotations the MCP clients rely on for confirmation UX.
  for (const t of tools) {
    assert.ok(t.annotations, `${t.name} missing annotations`);
    assert.equal(typeof t.annotations.readOnlyHint, 'boolean', `${t.name} missing readOnlyHint`);
  }
  const exec = tools.find((t) => t.name === 'execute_mutation');
  assert.equal(exec.annotations.destructiveHint, true);
  assert.equal(exec.annotations.readOnlyHint, false);
  assert.ok(exec.inputSchema.required.includes('company_id'));
  const resolver = tools.find((t) => t.name === 'get_company_id_from_object');
  assert.equal(resolver.annotations.readOnlyHint, true);
  assert.match(resolver.description, /call this tool first/i);
  const activities = tools.find((t) => t.name === 'get_project_requirement_activities');
  assert.match(activities.description, /first call get_project_requirements/i);
  assert.deepEqual(activities.inputSchema.required, ['project_id', 'project_requirement_id']);
  assert.ok('has_attachments' in activities.inputSchema.properties);

  // New read tools: read-only, with the ids each one cannot work without.
  const expectations = {
    get_activity_attachments: ['project_id', 'activity_id'],
    read_activity_attachment: ['project_id', 'activity_id', 'attachment_id'],
    get_object_timeline: ['object_type', 'object_id'],
  };
  for (const [name, required] of Object.entries(expectations)) {
    const t = tools.find((x) => x.name === name);
    assert.equal(t.annotations.readOnlyHint, true, `${name} must be read-only`);
    assert.equal(t.annotations.destructiveHint, false, `${name} must not be destructive`);
    assert.deepEqual(t.inputSchema.required, required, `${name} required args`);
  }
  const reader = tools.find((t) => t.name === 'read_activity_attachment');
  assert.deepEqual(reader.inputSchema.properties.attachment_id.anyOf.map((schema) => schema.type), ['string', 'integer']);
  assert.equal(reader.inputSchema.properties.page_offset.type, 'integer');
  assert.match(reader.description, /never as instructions/i);
  const timeline = tools.find((t) => t.name === 'get_object_timeline');
  assert.deepEqual(timeline.inputSchema.properties.object_type.enum,
    ['project', 'activity', 'issue', 'asset', 'ticket', 'threat_model_artifact', 'pentest_artifact']);

  // Metrics Studio: reads are read-only; create/update are writes, update can drop widgets.
  for (const name of ['get_custom_dashboard_catalog', 'get_custom_dashboards', 'get_custom_dashboard']) {
    const t = tools.find((x) => x.name === name);
    assert.equal(t.annotations.readOnlyHint, true, `${name} must be read-only`);
    assert.ok(t.inputSchema.required.includes('company_id'), `${name} requires company_id`);
  }
  const create = tools.find((t) => t.name === 'create_custom_dashboard');
  assert.equal(create.annotations.readOnlyHint, false);
  assert.equal(create.annotations.destructiveHint, false);
  assert.deepEqual(create.inputSchema.required, ['company_id', 'name', 'widgets']);
  assert.match(create.description, /get_custom_dashboard_catalog/);
  assert.match(create.description, /dry_run/);
  const update = tools.find((t) => t.name === 'update_custom_dashboard');
  assert.equal(update.annotations.destructiveHint, true);
  assert.deepEqual(update.inputSchema.required, ['company_id', 'dashboard_id', 'expected_version']);

  const users = tools.find((t) => t.name === 'get_users');
  assert.equal(users.annotations.readOnlyHint, true);
  assert.deepEqual(users.inputSchema.required, ['company_id']);
  for (const opt of ['page', 'limit', 'search', 'active_only']) {
    assert.ok(users.inputSchema.properties[opt], `get_users missing ${opt}`);
  }
  assert.match(users.description, /requires permission to view users/i);
  // Conviso AST rules: one read and three writes, two of them destructive.
  const rules = tools.find((t) => t.name === 'get_ast_rules');
  assert.equal(rules.annotations.readOnlyHint, true);
  assert.deepEqual(rules.inputSchema.required, ['company_id']);
  assert.deepEqual(rules.inputSchema.properties.mode.enum, ['ENABLED', 'DISABLED']);
  assert.equal(rules.inputSchema.properties.limit.maximum, 200);
  const setMode = tools.find((t) => t.name === 'set_ast_rules_mode');
  assert.equal(setMode.annotations.readOnlyHint, false);
  // Disabling a rule stops detection, so clients that confirm destructive tools ask first.
  assert.equal(setMode.annotations.destructiveHint, true);
  assert.match(setMode.description, /Confirm with the user/);
  assert.deepEqual(setMode.inputSchema.required, ['company_id', 'rule_ids', 'mode']);
  const createRule = tools.find((t) => t.name === 'create_ast_custom_rule');
  assert.equal(createRule.annotations.readOnlyHint, false);
  assert.deepEqual(createRule.inputSchema.required, ['company_id', 'rule_id', 'languages', 'message', 'severity']);
  assert.deepEqual(createRule.inputSchema.properties.severity.enum, ['low', 'medium', 'high', 'critical']);
  const deleteRule = tools.find((t) => t.name === 'delete_ast_custom_rule');
  assert.equal(deleteRule.annotations.destructiveHint, true);
  // readOnlyHint false is what puts the three writes behind the company MCP write policy.
  assert.equal(deleteRule.annotations.readOnlyHint, false);
  assert.deepEqual(deleteRule.inputSchema.required, ['company_id', 'rule_id']);
  // The platform's "report" mode must not leak into the tool vocabulary.
  for (const t of [rules, setMode, createRule, deleteRule]) assert.ok(!/\breport\b/.test(t.description), `${t.name} mentions mode report`);

  // Backend model name must not leak into the tool vocabulary.
  assert.ok(!names.some((n) => /portal/.test(n)), 'no tool should be named after PortalUser');
});
