import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const SERVER = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'conviso_mcp', 'server.js');

// Spawns the real server over stdio and performs the MCP handshake — the failure mode unit
// tests can't catch (broken imports, bad tool registration, JSON catalog loading).
function handshake(env = {}) {
  return handshakeFull(env).then((r) => r.tools);
}

function handshakeFull(env = {}) {
  return new Promise((resolveP, rejectP) => {
    let init = null;
    const child = spawn(process.execPath, [SERVER], {
      env: {
        ...process.env,
        CONVISO_API_KEY: 'test-key-not-real',
        CONVISO_MCP_TOOLSETS: '',
        CONVISO_MCP_READ_ONLY: '',
        CONVISO_MCP_ALWAYS_LOAD: '',
        ...env,
      },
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
          if (m.id === 0) init = m.result;
          if (m.id === 1) {
            clearTimeout(timer);
            child.kill();
            resolveP({ tools: m.result.tools, init });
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
  for (const required of ['get_companies', 'get_company_id_from_object', 'get_issues', 'list_mutations', 'describe_mutation', 'execute_mutation', 'run_dast', 'get_tickets', 'get_project_types', 'get_project_requirement_activities', 'get_activity_attachments', 'read_activity_attachment', 'get_object_timeline', 'get_custom_dashboard_catalog', 'get_custom_dashboards', 'get_custom_dashboard', 'create_custom_dashboard', 'update_custom_dashboard', 'get_users', 'get_branches', 'upload_attachment', 'get_ast_rules', 'set_ast_rules_mode', 'create_ast_custom_rule', 'delete_ast_custom_rule']) {
    assert.ok(names.includes(required), `missing tool ${required}`);
  }
  // Consolidated away in v0.6.0 — must not resurface.
  assert.ok(!names.includes('get_issues_by_project_id'));
  assert.ok(!names.includes('get_issues_by_asset_id'));
  // Replaced by url in get_issue/get_project and url_pattern in the lists (v0.13.0).
  assert.ok(!names.includes('create_issue_url'));
  assert.ok(!names.includes('create_project_url'));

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
  assert.equal(rules.inputSchema.properties.limit.maximum, 100);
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

  // Branches: the reads that depend on one can name it, and say what they read without it.
  const branches = tools.find((t) => t.name === 'get_branches');
  assert.equal(branches.annotations.readOnlyHint, true);
  assert.deepEqual(branches.inputSchema.required, ['company_id', 'asset_id']);
  const issues = tools.find((t) => t.name === 'get_issues');
  assert.equal(issues.inputSchema.properties.branches.type, 'array');
  assert.equal(issues.inputSchema.properties.all_branches.type, 'boolean');
  assert.match(issues.description, /default branch/);
  assert.ok(tools.find((t) => t.name === 'get_scan_histories').inputSchema.properties.branches);
  assert.ok(tools.find((t) => t.name === 'get_sbom_components').inputSchema.properties.branch_id);
  assert.ok(tools.find((t) => t.name === 'create_source_code_vulnerability').inputSchema.properties.branch_id);
  for (const name of ['get_top_vulnerabilities', 'get_mttr_over_time']) {
    assert.match(tools.find((t) => t.name === name).description, /only their default branch/, name);
  }

  // Uploads (stdio): a write that reads local files, under rules the description states.
  const upload = tools.find((t) => t.name === 'upload_attachment');
  assert.equal(upload.annotations.readOnlyHint, false);
  assert.equal(upload.annotations.destructiveHint, false);
  assert.deepEqual(upload.inputSchema.required, ['company_id', 'target', 'target_id', 'file_paths']);
  assert.deepEqual(upload.inputSchema.properties.target.enum, ['issue', 'project', 'activity']);
  assert.equal(upload.inputSchema.properties.file_paths.maxItems, 10);
  assert.match(upload.description, /hidden files and folders are refused/);
  assert.match(upload.description, /asked to send/);
  const status = tools.find((t) => t.name === 'change_issue_status');
  assert.equal(status.inputSchema.properties.evidence_files.type, 'array');
  // Backend model name must not leak into the tool vocabulary.
  assert.ok(!names.some((n) => /portal/.test(n)), 'no tool should be named after PortalUser');
});

test('tools/list carries no JSON Schema noise and every page size is capped', async () => {
  const { tools, init } = await handshakeFull();
  const text = JSON.stringify(tools);
  assert.ok(!text.includes('$schema'), 'no $schema URI in input schemas');
  assert.ok(!text.includes('9007199254740991'), 'no safe-integer bounds');
  assert.ok(!text.includes('"additionalProperties":{}'), 'no empty additionalProperties');
  assert.ok(!text.includes('propertyNames'), 'no propertyNames on records');
  for (const t of tools) {
    const limit = t.inputSchema.properties?.limit;
    if (limit) assert.ok(limit.maximum <= 100, `${t.name} limit must be capped`);
    assert.equal(t.inputSchema.type, 'object', `${t.name} input schema is an object`);
    assert.equal(t._meta, undefined, `${t.name} is not always-loaded by default`);
  }
  // Records still say they are objects; looser widgets still list their known fields.
  const issues = tools.find((t) => t.name === 'get_issues');
  assert.deepEqual(issues.inputSchema.properties.extra_filters, { type: 'object' });
  const create = tools.find((t) => t.name === 'create_custom_dashboard');
  assert.ok(create.inputSchema.properties.widgets.items.properties.metric);
  assert.match(init.instructions, /get_companies/);
  assert.match(init.instructions, /totalCount/);
});

test('CONVISO_MCP_READ_ONLY and CONVISO_MCP_TOOLSETS narrow the tools offered', async () => {
  const readOnly = await handshake({ CONVISO_MCP_READ_ONLY: 'true' });
  const names = readOnly.map((t) => t.name);
  assert.equal(names.length, 40, names.join(','));
  assert.ok(readOnly.every((t) => t.annotations.readOnlyHint === true));
  for (const gone of ['execute_mutation', 'list_mutations', 'describe_mutation', 'create_custom_dashboard', 'change_issue_status', 'upload_attachment']) {
    assert.ok(!names.includes(gone), `${gone} must not be offered read-only`);
  }

  const issuesOnly = (await handshake({ CONVISO_MCP_TOOLSETS: 'issues' })).map((t) => t.name).sort();
  assert.deepEqual(issuesOnly, [
    'change_issue_status', 'create_source_code_vulnerability', 'get_companies', 'get_company_id_from_object',
    'get_company_info', 'get_issue', 'get_issues', 'get_today_date', 'get_top_vulnerabilities',
  ]);

  const both = (await handshake({ CONVISO_MCP_TOOLSETS: 'issues, metrics', CONVISO_MCP_READ_ONLY: '1' })).map((t) => t.name).sort();
  assert.deepEqual(both, [
    'get_companies', 'get_company_id_from_object', 'get_company_info', 'get_issue', 'get_issues',
    'get_mttr_over_time', 'get_overall_risk_score_history', 'get_today_date', 'get_top_vulnerabilities',
  ]);
});

test('the ast_rules toolset offers the four AST rule tools, and only the read in read-only mode', async () => {
  const core = ['get_companies', 'get_company_id_from_object', 'get_company_info', 'get_today_date'];
  const all = (await handshake({ CONVISO_MCP_TOOLSETS: 'ast_rules' })).map((t) => t.name).sort();
  assert.deepEqual(all, [...core, 'get_ast_rules', 'set_ast_rules_mode', 'create_ast_custom_rule', 'delete_ast_custom_rule'].sort());
  const readOnly = (await handshake({ CONVISO_MCP_TOOLSETS: 'ast_rules', CONVISO_MCP_READ_ONLY: 'true' })).map((t) => t.name).sort();
  assert.deepEqual(readOnly, [...core, 'get_ast_rules'].sort());
});

test('CONVISO_MCP_ALWAYS_LOAD marks the named tools for Claude Code to load up front', async () => {
  const tools = await handshake({ CONVISO_MCP_ALWAYS_LOAD: 'get_companies,get_issues' });
  const marked = tools.filter((t) => t._meta?.['anthropic/alwaysLoad'] === true).map((t) => t.name).sort();
  assert.deepEqual(marked, ['get_companies', 'get_issues']);
});

test('every tool belongs to exactly one toolset', async () => {
  const { TOOLSETS } = await import('../src/conviso_mcp/toolsets.js');
  const grouped = Object.values(TOOLSETS).flat();
  assert.equal(new Set(grouped).size, grouped.length, 'a tool is listed in two toolsets');
  const names = (await handshake()).map((t) => t.name).sort();
  assert.deepEqual([...grouped].sort(), names);
});
