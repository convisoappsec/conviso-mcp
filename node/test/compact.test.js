import { test } from 'node:test';
import assert from 'node:assert/strict';
import { z } from 'zod';

import {
  cleanJsonSchema, compactMttr, compactResult, truncateListDescriptions,
} from '../src/conviso_mcp/compact.js';
import { toolFilterFromEnv } from '../src/conviso_mcp/toolsets.js';

const issue = (id, extra = {}) => ({
  id: String(id),
  title: `Issue ${id}`,
  severity: id % 2 ? 'HIGH' : 'LOW',
  sla: null,
  assignedUsers: [],
  asset: { id: '7', name: 'api' },
  project: { id: '3', label: 'P', company: { id: '99' } },
  ...extra,
});

test('compactResult drops empty values, the page the model asked for and echoes of its company', () => {
  const data = {
    issues: {
      collection: [issue(1), issue(2, { asset: { id: '8', name: 'web' } })],
      metadata: { totalCount: 2, totalPages: 1, currentPage: 1, limitValue: 10 },
    },
  };
  const out = compactResult(data, { companyId: 99 });
  assert.deepEqual(out.issues.metadata, { totalCount: 2 });
  const first = out.issues.collection[0];
  assert.equal('sla' in first, false);
  assert.equal('assignedUsers' in first, false);
  assert.deepEqual(first.project, { id: '3', label: 'P' }, 'company { id } equal to the company passed is dropped');
  // Input untouched.
  assert.equal(data.issues.collection[0].sla, null);
  assert.deepEqual(data.issues.metadata.limitValue, 10);
});

test('compactResult keeps what carries information', () => {
  const out = compactResult({
    issues: {
      collection: [],
      metadata: { totalCount: 0, totalPages: 0, currentPage: 1, limitValue: 10 },
    },
    other: { company: { id: '12' }, flag: false, zero: 0, page: { currentPage: 2, totalPages: 5 } },
  }, { companyId: 99 });
  assert.deepEqual(out.issues, { collection: [], metadata: { totalCount: 0 } }, 'an empty page stays an empty page');
  assert.deepEqual(out.other.company, { id: '12' }, 'another company is not an echo');
  assert.equal(out.other.flag, false);
  assert.equal(out.other.zero, 0);
  const paged = compactResult({ x: { metadata: { totalCount: 90, totalPages: 9, currentPage: 3, limitValue: 10 } } });
  assert.deepEqual(paged.x.metadata, { totalCount: 90, totalPages: 9, currentPage: 3 });
});

test('compactResult moves fields equal in every item of a page to same_for_all', () => {
  const page = { collection: [issue(1), issue(2), issue(3)] };
  const out = compactResult({ issues: page }, { companyId: 99 });
  assert.deepEqual(out.issues.same_for_all, { asset: { id: '7', name: 'api' }, project: { id: '3', label: 'P' } });
  for (const item of out.issues.collection) {
    assert.equal('project' in item, false);
    assert.equal('asset' in item, false);
    assert.ok(item.id && item.title && item.severity, 'fields that differ stay in the item');
  }
  // Two items are too few to bother.
  const two = compactResult({ issues: { collection: [issue(1), issue(3)] } });
  assert.equal(two.issues.same_for_all, undefined);
});

test('compactResult leaves strings and other scalars alone', () => {
  assert.equal(compactResult('https://x'), 'https://x');
  assert.equal(compactResult(null), null);
});

test('compactMttr sends each series as the days it moved, rounded, plus the period value', () => {
  const dates = ['2026-01-01', '2026-01-02', '2026-01-03', '2026-01-04'];
  const out = compactMttr({
    mttrOverTime: {
      dates,
      all: [0, 2.123456789012345, 2.123456789012345, 3.98765],
      critical: [0, 0, 0, 0],
      high: [0, 0, 1.005, 1.004],
      low: [0, 0, 0, 0], medium: [0, 0, 0, 0], notification: [0, 0, 0, 0],
    },
  }).mttrOverTime;
  assert.equal(out.first_date, '2026-01-01');
  assert.equal(out.last_date, '2026-01-04');
  assert.deepEqual(out.all, { value_at_end: 3.99, changes: { '2026-01-02': 2.12, '2026-01-04': 3.99 } });
  assert.deepEqual(out.critical, { value_at_end: 0 });
  assert.deepEqual(out.high.changes, { '2026-01-03': 1 }, 'a change hidden by rounding is not a change');
  assert.match(out.how_to_read, /holds until the next/);
  // Rebuilding the daily series from the changes gives the rounded original.
  const rebuilt = dates.map((d) => {
    let v = 0;
    for (const [day, value] of Object.entries(out.all.changes)) if (day <= d) v = value;
    return v;
  });
  assert.deepEqual(rebuilt, [0, 2.12, 2.12, 3.99]);
  // Shapes it does not know pass through.
  assert.deepEqual(compactMttr({ mttrOverTime: { dates: [] } }), { mttrOverTime: { dates: [] } });
  assert.equal(compactMttr(null), null);
});

test('truncateListDescriptions cuts long text at a word and marks it', () => {
  const items = [{ description: 'short' }, { description: `${'word '.repeat(100)}end` }, { description: null }];
  assert.equal(truncateListDescriptions(items, 50), 1);
  assert.equal(items[0].description, 'short');
  assert.ok(items[1].description.length <= 51);
  assert.ok(items[1].description.endsWith('…'));
  assert.ok(!items[1].description.includes('wo…'), 'cut at a word boundary');
});

test('cleanJsonSchema removes zod noise and keeps every constraint that means something', () => {
  const schema = z.object({
    company_id: z.number(),
    limit: z.number().int().min(1).max(100).optional(),
    offset: z.number().int().nonnegative().optional(),
    any_int: z.number().int().optional(),
    filters: z.record(z.string(), z.any()).optional(),
    loose: z.looseObject({ title: z.string().min(1) }),
    kind: z.enum(['A', 'B']).default('A'),
    either: z.union([z.string().min(1), z.number().int()]),
  });
  const raw = z.toJSONSchema(schema, { target: 'draft-7', io: 'input' });
  const clean = cleanJsonSchema(raw);
  assert.equal(clean.$schema, undefined);
  assert.deepEqual(clean.properties.limit, { type: 'integer', minimum: 1, maximum: 100 });
  assert.deepEqual(clean.properties.offset, { type: 'integer', minimum: 0 });
  assert.deepEqual(clean.properties.any_int, { type: 'integer' });
  assert.deepEqual(clean.properties.filters, { type: 'object' });
  assert.deepEqual(clean.properties.loose.properties.title, { type: 'string', minLength: 1 });
  assert.equal(clean.properties.loose.additionalProperties, undefined);
  assert.deepEqual(clean.properties.kind.enum, ['A', 'B']);
  assert.equal(clean.properties.kind.default, 'A');
  assert.deepEqual(clean.properties.either.anyOf, [{ type: 'string', minLength: 1 }, { type: 'integer' }]);
  assert.deepEqual(clean.required, raw.required);
  // additionalProperties: false is a constraint, not noise.
  assert.equal(cleanJsonSchema({ type: 'object', additionalProperties: false }).additionalProperties, false);
  // A property may be called like a keyword.
  const named = cleanJsonSchema({ type: 'object', properties: { minimum: { type: 'number' }, $schema: { type: 'string' } } });
  assert.deepEqual(Object.keys(named.properties), ['minimum', '$schema']);
});

test('toolFilterFromEnv: all by default, groups and read-only on request, unknown names reported', () => {
  const all = toolFilterFromEnv({});
  assert.equal(all.allows('execute_mutation', { write: true }), true);
  assert.equal(all.allows('get_users'), true);
  assert.deepEqual(all.warnings, []);

  const some = toolFilterFromEnv({ CONVISO_MCP_TOOLSETS: 'Issues, nope', CONVISO_MCP_READ_ONLY: 'TRUE', CONVISO_MCP_ALWAYS_LOAD: 'get_issues,bogus' });
  assert.equal(some.allows('get_companies'), true, 'core is always on');
  assert.equal(some.allows('get_issues'), true);
  assert.equal(some.allows('get_users'), false);
  assert.equal(some.allows('change_issue_status', { write: true }), false);
  assert.equal(some.alwaysLoad('get_issues'), true);
  assert.equal(some.warnings.length, 2);
  assert.match(some.warnings[0], /nope/);
  assert.match(some.warnings[1], /bogus/);

  assert.equal(toolFilterFromEnv({ CONVISO_MCP_TOOLSETS: 'all' }).allows('get_users'), true);
  assert.equal(toolFilterFromEnv({ CONVISO_MCP_READ_ONLY: 'false' }).readOnly, false);
});
