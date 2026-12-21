// Smaller tool results and tool definitions, for the clients that send every byte of them to
// the model. Each transform here keeps what the model can use: it drops what carries no
// information (nulls, empty values, the page the model asked for, the company it passed) or
// writes the same information in fewer characters. The few that cut content (requirement
// descriptions in a list) say so in the result and name the tool that returns it whole.

const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

function isEmpty(v) {
  return v === null || v === undefined || v === ''
    || (Array.isArray(v) && v.length === 0)
    || (isPlainObject(v) && Object.keys(v).length === 0);
}

// An empty page of results is an answer ("none"), not noise.
const KEEP_WHEN_EMPTY = new Set(['collection']);

// Items in a list at least this long have their identical fields moved to same_for_all.
const MIN_ITEMS_TO_HOIST = 3;

function compactMetadata(m) {
  const out = { ...m };
  delete out.limitValue; // the page size the model asked for, or the tool's default
  if (out.currentPage === 1) delete out.currentPage;
  if (out.totalPages === 0 || out.totalPages === 1) delete out.totalPages;
  return out;
}

// { id } of the company the model passed: it already knows it.
function isCompanyEcho(key, value, companyId) {
  if (key !== 'company' || companyId === undefined || companyId === null) return false;
  if (!isPlainObject(value)) return false;
  const keys = Object.keys(value);
  return keys.length === 1 && keys[0] === 'id' && String(value.id) === String(companyId);
}

// Fields that hold the same value in every item of a page, moved once to same_for_all.
function hoistSharedFields(container) {
  const items = container.collection;
  if (!Array.isArray(items) || items.length < MIN_ITEMS_TO_HOIST) return;
  if (!items.every(isPlainObject)) return;
  const shared = {};
  for (const key of Object.keys(items[0])) {
    if (key === 'id') continue;
    const first = JSON.stringify(items[0][key]);
    if (items.every((item) => key in item && JSON.stringify(item[key]) === first)) {
      shared[key] = items[0][key];
    }
  }
  if (!Object.keys(shared).length) return;
  for (const item of items) for (const key of Object.keys(shared)) delete item[key];
  container.same_for_all = { ...(container.same_for_all || {}), ...shared };
}

function prune(value, ctx) {
  if (Array.isArray(value)) return value.map((v) => prune(v, ctx));
  if (!isPlainObject(value)) return value;
  const out = {};
  for (const [key, raw] of Object.entries(value)) {
    if (isCompanyEcho(key, raw, ctx.companyId)) continue;
    let v = prune(raw, ctx);
    if (key === 'metadata' && isPlainObject(v)) v = compactMetadata(v);
    if (isEmpty(v) && !KEEP_WHEN_EMPTY.has(key)) continue;
    out[key] = v;
  }
  if (Array.isArray(out.collection)) hoistSharedFields(out);
  return out;
}

/**
 * The result of a read tool, without what carries no information for the model.
 * companyId: the company the model passed, so { id } echoes of it can go.
 */
export function compactResult(data, { companyId } = {}) {
  if (!isPlainObject(data) && !Array.isArray(data)) return data;
  return prune(data, { companyId });
}

const MTTR_SERIES = ['all', 'critical', 'high', 'medium', 'low', 'notification'];

const round2 = (v) => Math.round((Number(v) || 0) * 100) / 100;

/**
 * mttrOverTime sends one date and six cumulative values per day, each with up to 15
 * decimals. The values only move on days an issue was fixed, so each series is sent as the
 * days it moved, rounded to 2 decimals, plus its value at the end of the period.
 */
export function compactMttr(data) {
  const m = data?.mttrOverTime;
  if (!isPlainObject(m) || !Array.isArray(m.dates) || !m.dates.length) return data;
  const dates = m.dates;
  const out = {
    first_date: dates[0],
    last_date: dates[dates.length - 1],
    how_to_read: 'Values are days. value_at_end is the MTTR of the whole period: the mean time to resolve the issues fixed from first_date to last_date. changes lists the running value on each day it moved (from first_date up to that day); it holds until the next listed day and is 0 before the first one.',
  };
  for (const name of MTTR_SERIES) {
    const values = m[name];
    if (!Array.isArray(values)) continue;
    const changes = {};
    let previous = 0;
    values.forEach((v, i) => {
      const r = round2(v);
      if (r !== previous && dates[i] !== undefined) {
        changes[dates[i]] = r;
        previous = r;
      }
    });
    out[name] = Object.keys(changes).length
      ? { value_at_end: round2(values[values.length - 1]), changes }
      : { value_at_end: 0 };
  }
  return { mttrOverTime: out };
}

export const LIST_DESCRIPTION_CHARS = 300;

/** Cut long descriptions in a list; the full text stays one call away. */
export function truncateListDescriptions(items, max = LIST_DESCRIPTION_CHARS) {
  let cut = 0;
  for (const item of items || []) {
    const text = item?.description;
    if (typeof text !== 'string' || text.length <= max) continue;
    const slice = text.slice(0, max);
    const lastSpace = slice.lastIndexOf(' ');
    item.description = `${(lastSpace > max * 0.6 ? slice.slice(0, lastSpace) : slice).trimEnd()}…`;
    cut += 1;
  }
  return cut;
}

// Bounds zod gives every .int() and that say nothing a JSON integer does not.
const SAFE_BOUNDS = new Set([Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER]);
// Keys whose values are data, not schemas: never cleaned.
const DATA_KEYS = new Set(['enum', 'const', 'default', 'examples', 'required']);
// Keys whose values map names to schemas.
const SCHEMA_MAPS = new Set(['properties', 'patternProperties', '$defs', 'definitions']);

/**
 * A tool's input schema without what the model reads as noise: the $schema URI, the
 * safe-integer bounds of every .int(), additionalProperties: {} (any value, the default)
 * and propertyNames: {type: string} (every JSON key is a string). Validation is unchanged:
 * the server still checks every call against the zod schema.
 */
export function cleanJsonSchema(node, top = true) {
  if (Array.isArray(node)) return node.map((n) => cleanJsonSchema(n, false));
  if (!isPlainObject(node)) return node;
  const out = {};
  for (const [key, value] of Object.entries(node)) {
    if (top && key === '$schema') continue;
    if ((key === 'minimum' || key === 'maximum') && SAFE_BOUNDS.has(value)) continue;
    if (key === 'additionalProperties' && isPlainObject(value) && !Object.keys(value).length) continue;
    if (key === 'propertyNames' && isPlainObject(value) && value.type === 'string' && Object.keys(value).length === 1) continue;
    if (DATA_KEYS.has(key)) out[key] = value;
    else if (SCHEMA_MAPS.has(key) && isPlainObject(value)) {
      out[key] = Object.fromEntries(Object.entries(value).map(([k, s]) => [k, cleanJsonSchema(s, false)]));
    } else out[key] = cleanJsonSchema(value, false);
  }
  return out;
}
