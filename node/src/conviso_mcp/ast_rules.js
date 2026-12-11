/**
 * Conviso AST rules: list, enable/disable, create and delete the SAST rules of a company.
 *
 * The rule catalog (astRulesInfo) gives each rule's languages and severity. Whether a rule runs
 * lives in the AST configuration (astConfig, sast.policy.rules[].mode), which the platform
 * resolves in layers: global defaults, then the company, then an asset. updateAstConfig merges
 * the rules it receives by id into the level it is sent to, so the tools send only the rules
 * they change. Checked against the production API:
 *   - mode accepts only "report" (shown as Enabled in the platform) and "disabled";
 *   - an asset-level mode wins over the company's for that rule; the asset keeps following the
 *     company for every other rule;
 *   - updateAstConfig accepts rule ids that do not exist and stores them, so ids are checked
 *     against the catalog before any write;
 *   - deleting a custom rule leaves its mode entries behind, and a "disabled" entry applies again
 *     to a later rule created with the same id (see deleteAstCustomRule);
 *   - custom rule ids must start with "custom."; the platform does not validate languages;
 *   - the mutations report validation failures in their payload `errors`, not as GraphQL errors.
 */

export const RULE_MODES = ['ENABLED', 'DISABLED'];
export const CUSTOM_RULE_SEVERITIES = ['low', 'medium', 'high', 'critical'];
export const CUSTOM_RULE_PREFIX = 'custom.';
export const DEFAULT_RULES_LIMIT = 50;
export const MAX_RULES_LIMIT = 200;
// Platform limit for a custom rule id, prefix included (AstV2::CustomRuleValidator).
export const MAX_RULE_ID_LENGTH = 255;
// What follows the prefix in a new rule id: Semgrep-style ids only. Rule ids show up in every
// finding and come back to the model in get_ast_rules, so free text (spaces, line breaks,
// sentences) is refused.
const RULE_ID_BODY = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
// Size caps on what create_ast_custom_rule sends. Generous for real Semgrep rules; they keep a
// caller from storing a huge message or pattern that every finding and scan then carries.
export const MAX_RULE_MESSAGE_LENGTH = 2000;
export const MAX_RULE_LANGUAGES = 20;
export const MAX_RULE_FIELD_LENGTH = 20000; // each detection field, metadata and fix, as JSON
const RULE_SIZED_FIELDS = [
  'pattern', 'patterns', 'pattern_either', 'pattern_regex', 'pattern_inside', 'pattern_not',
  'pattern_not_inside', 'pattern_not_regex', 'metadata', 'fix',
];

// The platform's values for RULE_MODES.
const PLATFORM_MODE = { ENABLED: 'report', DISABLED: 'disabled' };
const SCAN_CONFIGS_PER_PAGE = 100; // platform max_limit for paginated collections
const MAX_SCAN_CONFIG_PAGES = 10;
const ASSET_READS_IN_PARALLEL = 5;

const NOTES = {
  company: 'Company-level modes apply to every asset that inherits the company SAST settings, from its next scan. An asset that set its own mode for a rule keeps it.',
  asset: 'Asset-level modes override the company for these rules only; the asset keeps following the company for every other rule. To make the asset follow the company again, use Restore Defaults in the asset scan config SAST settings on the platform.',
  assetPinned: 'Every rule in rule_ids is now set on the asset itself, including those in unchanged (they already had this mode through the company settings), so later company changes to them no longer apply to this asset.',
  findings: 'Disabling a rule does not close or delete the findings it already reported.',
};

function publicError(status, message, data) {
  const e = new Error(message);
  e.status = status;
  e.publicMessage = message;
  if (data) e.publicData = data;
  return e;
}

function parseJson(value) {
  if (typeof value !== 'string') return value;
  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
}

/** "custom.x" stays as is; "x" becomes "custom.x" (the platform adds the same prefix in its editor). */
export function customRuleId(ruleId) {
  const id = String(ruleId ?? '').trim();
  return id.startsWith(CUSTOM_RULE_PREFIX) ? id : `${CUSTOM_RULE_PREFIX}${id}`;
}

// --- GraphQL documents ------------------------------------------------------

export const RULES_QUERY = `
  query AstRules($companyId: ID!, $assetId: ID, $withAsset: Boolean!) {
    astRulesInfo(companyId: $companyId) { info }
    company: astConfig(companyId: $companyId, includeCustomRules: true) { config }
    asset: astConfig(companyId: $companyId, assetId: $assetId, includeCustomRules: true) @include(if: $withAsset) { config }
  }
`;

export const SCAN_CONFIGS_QUERY = `
  query AstScanConfigs($companyId: ID!, $page: Int!, $perPage: Int!) {
    scanConfigs(companyId: $companyId, pagination: { page: $page, perPage: $perPage }, filters: { scanType: AST }) {
      collection { overriddenModules asset { id } branch { id } }
      metadata { totalPages }
    }
  }
`;

export const ASSET_RULE_MODE_QUERY = `
  query AstAssetConfig($companyId: ID!, $assetId: ID!) {
    astConfig(companyId: $companyId, assetId: $assetId, includeCustomRules: true) { config }
  }
`;

// The only three mutations this module sends (operation_allowlist.js DEDICATED_MUTATIONS).
export const UPDATE_CONFIG_MUTATION = `
  mutation UpdateAstConfig($input: UpdateAstConfigInput!) {
    updateAstConfig(input: $input) { errors }
  }
`;

export const CREATE_RULE_MUTATION = `
  mutation CreateAstCustomRule($input: CreateAstCustomRuleInput!) {
    createAstCustomRule(input: $input) { errors rule }
  }
`;

export const DELETE_RULE_MUTATION = `
  mutation DeleteAstCustomRule($input: DeleteAstCustomRuleInput!) {
    deleteAstCustomRule(input: $input) { errors success }
  }
`;

// --- Errors -------------------------------------------------------------------

/**
 * GraphQL errors read by extensions.code, never by message. Unknown errors pass through
 * unchanged: sanitizeError hides them and returns only the GraphQL messages as details.
 */
export function mapAstError(err, { companyId = null } = {}) {
  const codes = (err?.graphqlExtensions || []).map((x) => x?.code);
  if (codes.includes('NOT_AUTHORIZED')) {
    const e = publicError(403, 'Not authorized to view or change the AST configuration of this company.');
    e.authHint = `The API key's user needs access to the AST settings (DevSecOps > Scan Setup) of company ${companyId ?? ''}`.trim();
    return e;
  }
  return err;
}

/** Payload errors of the AST mutations, e.g. "AstV2::CustomRuleValidator - rule already exists". */
function payloadErrors(errors) {
  return (Array.isArray(errors) ? errors : [])
    .filter((x) => typeof x === 'string' && x)
    .map((x) => x.replace(/^AstV2::\w+ - /, ''));
}

function rejectOnPayloadErrors(errors, message) {
  const list = payloadErrors(errors);
  if (list.length) throw publicError(400, message, { errors: list });
}

/** fn over every item, at most `limit` at a time, results in item order. */
async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next;
      next += 1;
      results[i] = await fn(items[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

async function run(execute, query, variables, context) {
  try {
    return await execute(query, variables);
  } catch (err) {
    throw mapAstError(err, context);
  }
}

// --- Rule state -----------------------------------------------------------------

function modesOf(config) {
  const rules = parseJson(config)?.sast?.policy?.rules;
  const modes = new Map();
  for (const rule of Array.isArray(rules) ? rules : []) {
    if (rule?.id) modes.set(rule.id, rule.mode);
  }
  return modes;
}

function toMode(platformMode) {
  if (platformMode === PLATFORM_MODE.ENABLED) return 'ENABLED';
  if (platformMode === PLATFORM_MODE.DISABLED) return 'DISABLED';
  return null;
}

/**
 * Catalog rules with their mode at the requested level. Mode entries without a catalog rule
 * (left behind by deleted custom rules) are not rules and are left out.
 */
export function buildRuleState(data, { assetId = null } = {}) {
  const info = parseJson(data?.astRulesInfo?.info)?.sast?.rules;
  if (!info || typeof info !== 'object') {
    throw publicError(502, 'The platform did not return the AST rule catalog.');
  }
  const companyModes = modesOf(data?.company?.config);
  const assetModes = assetId == null ? null : modesOf(data?.asset?.config);
  return Object.entries(info).map(([id, rule]) => {
    const companyMode = toMode(companyModes.get(id));
    const mode = assetModes ? toMode(assetModes.get(id)) : companyMode;
    const out = {
      id,
      custom: rule?.custom === true,
      severity: rule?.severity ?? null,
      languages: Array.isArray(rule?.languages) ? rule.languages : [],
      mode,
    };
    if (assetModes && companyMode !== mode) out.company_mode = companyMode;
    return out;
  });
}

async function fetchRuleData(execute, companyId, assetId) {
  const withAsset = assetId != null;
  return run(execute, RULES_QUERY, {
    companyId,
    assetId: withAsset ? assetId : null,
    withAsset,
  }, { companyId });
}

async function loadRuleState(execute, companyId, assetId) {
  return buildRuleState(await fetchRuleData(execute, companyId, assetId), { assetId });
}

function matches(rule, { search, languages, severities, mode, custom }) {
  if (search && !rule.id.toLowerCase().includes(search.toLowerCase())) return false;
  if (languages?.length) {
    const wanted = new Set(languages.map((l) => l.toLowerCase()));
    if (!rule.languages.some((l) => wanted.has(String(l).toLowerCase()))) return false;
  }
  if (severities?.length) {
    const wanted = new Set(severities.map((s) => s.toLowerCase()));
    if (!wanted.has(String(rule.severity).toLowerCase())) return false;
  }
  if (mode && rule.mode !== mode) return false;
  if (custom !== undefined && rule.custom !== custom) return false;
  return true;
}

function levelOf(assetId) {
  return assetId == null ? 'company' : 'asset';
}

// --- Tool entry points --------------------------------------------------------------

export async function getAstRules(execute, args = {}) {
  const { company_id: companyId, asset_id: assetId = null } = args;
  const limit = Math.min(Math.max(args.limit ?? DEFAULT_RULES_LIMIT, 1), MAX_RULES_LIMIT);
  const page = Math.max(args.page ?? 1, 1);
  const rules = await loadRuleState(execute, companyId, assetId);
  const filtered = rules.filter((r) => matches(r, args));
  const count = (list, pred) => list.filter(pred).length;
  return {
    level: levelOf(assetId),
    rules: filtered.slice((page - 1) * limit, page * limit),
    metadata: {
      totalCount: filtered.length,
      totalPages: Math.ceil(filtered.length / limit),
      currentPage: page,
      limitValue: limit,
    },
    summary: {
      total: rules.length,
      enabled: count(rules, (r) => r.mode === 'ENABLED'),
      disabled: count(rules, (r) => r.mode === 'DISABLED'),
      custom: count(rules, (r) => r.custom),
    },
    notes: [assetId == null ? NOTES.company : NOTES.asset],
  };
}

/** The distinct rule ids of a set_ast_rules_mode call, or a 400 (also run before the write-policy check). */
export function ruleModeIds(args = {}) {
  if (!RULE_MODES.includes(args.mode)) throw publicError(400, `mode must be one of ${RULE_MODES.join(', ')}.`);
  const ids = [...new Set((args.rule_ids || []).map((id) => String(id).trim()).filter(Boolean))];
  if (!ids.length) throw publicError(400, 'rule_ids must list at least one rule id.');
  return ids;
}

export async function setAstRulesMode(execute, args = {}) {
  const { company_id: companyId, asset_id: assetId = null, mode } = args;
  const ids = ruleModeIds(args);

  const rules = new Map((await loadRuleState(execute, companyId, assetId)).map((r) => [r.id, r]));
  const unknown = ids.filter((id) => !rules.has(id));
  if (unknown.length) {
    // The platform would store these silently and they would match no rule.
    throw publicError(404, 'Some rule ids are not in the AST rule catalog of this company. Nothing was changed. Find the ids with get_ast_rules.', {
      unknown_rule_ids: unknown,
    });
  }
  const changed = ids.filter((id) => rules.get(id).mode !== mode);
  const unchanged = ids.filter((id) => rules.get(id).mode === mode);
  // An asset may already have the mode only through the company settings. The asset-level
  // write is what makes it keep that mode when the company changes, so every id is sent there.
  const toSend = assetId == null ? changed : ids;
  if (toSend.length) {
    const input = {
      companyId,
      config: { sast: { policy: { rules: toSend.map((id) => ({ id, mode: PLATFORM_MODE[mode] })) } } },
    };
    if (assetId != null) input.assetId = assetId;
    const data = await run(execute, UPDATE_CONFIG_MUTATION, { input }, { companyId });
    rejectOnPayloadErrors(data?.updateAstConfig?.errors, 'The platform rejected the AST configuration change. Nothing was changed.');
  }
  const notes = assetId == null ? [NOTES.company] : [NOTES.asset, NOTES.assetPinned];
  if (mode === 'DISABLED') notes.push(NOTES.findings);
  return { level: levelOf(assetId), mode, changed, unchanged, notes };
}

/**
 * The id a new custom rule gets, or a 400. Needs no request, so the tool also runs it before
 * the write-policy check (server.js validate).
 */
export function newCustomRuleId(ruleId) {
  const id = customRuleId(ruleId);
  if (id === CUSTOM_RULE_PREFIX) throw publicError(400, 'rule_id is required.');
  if (id.length > MAX_RULE_ID_LENGTH) {
    throw publicError(400, `rule_id has ${id.length} characters with the ${CUSTOM_RULE_PREFIX} prefix; the platform allows at most ${MAX_RULE_ID_LENGTH}.`);
  }
  if (!RULE_ID_BODY.test(id.slice(CUSTOM_RULE_PREFIX.length))) {
    throw publicError(400, `rule_id may use only letters, digits, dots, hyphens and underscores, starting with a letter or digit after the ${CUSTOM_RULE_PREFIX} prefix, e.g. python.print-detection.`);
  }
  return id;
}

// The Semgrep operators a `patterns` or `pattern-either` item may use. The platform stores the
// operator lists as given and checks only pattern-regex, so a misspelled key (pattern_not
// instead of pattern-not) or a broken pattern would reach the scanner. Only trivial mistakes are
// caught here; validating the rule itself belongs to the platform.
const SEMGREP_OPERATORS = new Set([
  'pattern', 'patterns', 'pattern-either', 'pattern-inside', 'pattern-not', 'pattern-not-inside',
  'pattern-regex', 'pattern-not-regex', 'metavariable-regex', 'metavariable-pattern',
  'metavariable-comparison', 'metavariable-type', 'metavariable-analysis', 'metavariable-name',
  'focus-metavariable',
]);
// Operators whose value is code in the rule's language (not a regex, not a nested object).
const CODE_OPERATORS = new Set(['pattern', 'pattern-inside', 'pattern-not', 'pattern-not-inside']);
const CLOSERS = { ')': '(', ']': '[', '}': '{' };
// Semgrep languages whose patterns are free text, not code: brackets need not balance there.
const FREE_TEXT_LANGUAGES = new Set(['generic', 'regex', 'none']);
// The ways a pattern may be read. A quote or a slash is not a delimiter in every language (a Rust
// lifetime 'a, a JavaScript regex /[(]/ next to a division), so a pattern is refused only when
// every reading finds unbalanced brackets.
const READINGS = [
  { quotes: '"\'`', slashes: false },
  { quotes: '"`', slashes: false },
  { quotes: '"\'`', slashes: true },
  { quotes: '"`', slashes: true },
];

/** Where the brackets of a code pattern do not match in one reading, or null. */
function bracketProblem(code, { quotes, slashes }) {
  const stack = [];
  let quote = null;
  for (let i = 0; i < code.length; i += 1) {
    const c = code[i];
    if (c === '\\') {
      i += 1; // an escaped character is never a bracket nor a delimiter
    } else if (quote) {
      if (c === quote) quote = null;
    } else if (quotes.includes(c) || (slashes && c === '/')) {
      quote = c;
    } else if (c === '(' || c === '[' || c === '{') {
      stack.push(c);
    } else if (CLOSERS[c]) {
      if (stack.pop() !== CLOSERS[c]) return `an unexpected "${c}"`;
    }
  }
  if (quote) return null; // a delimiter that never closes: this reading cannot tell
  return stack.length ? `an unclosed "${stack.at(-1)}"` : null;
}

function checkCodePattern(code, where, ctx) {
  if (typeof code !== 'string' || !code.trim()) {
    throw publicError(400, `${where} must be a non-empty Semgrep pattern.`);
  }
  if (!ctx.brackets) return;
  const problems = READINGS.map((reading) => bracketProblem(code, reading));
  if (problems.every(Boolean)) {
    throw publicError(400, `${where} has ${problems[0]}: it is not valid Semgrep pattern syntax. If the pattern is valid, create the rule in the platform instead.`);
  }
}

/** An operator list (patterns, pattern-either): one Semgrep operator per item, checked recursively. */
function checkOperatorList(list, where, ctx) {
  if (!Array.isArray(list) || !list.length) {
    throw publicError(400, `${where} must be a non-empty list of Semgrep operators.`);
  }
  list.forEach((item, i) => {
    const at = `${where}[${i}]`;
    const keys = item && typeof item === 'object' && !Array.isArray(item) ? Object.keys(item) : [];
    if (keys.length !== 1) {
      throw publicError(400, `${at} must be an object with exactly one Semgrep operator, e.g. {"pattern-not": "..."}.`);
    }
    const [key] = keys;
    if (!SEMGREP_OPERATORS.has(key)) {
      const hyphenated = key.replace(/_/g, '-');
      const hint = SEMGREP_OPERATORS.has(hyphenated) ? ` Inside ${where} Semgrep operators use hyphens: "${hyphenated}".` : '';
      throw publicError(400, `${at} uses "${key}", which is not a Semgrep operator.${hint}`);
    }
    if (CODE_OPERATORS.has(key)) checkCodePattern(item[key], `${at}.${key}`, ctx);
    else if (key === 'patterns' || key === 'pattern-either') checkOperatorList(item[key], `${at}.${key}`, ctx);
  });
}

/** Trivial checks of the detection fields; the platform validates the rule itself. */
function checkDetection(args) {
  const ctx = {
    brackets: !(args.languages || []).some((l) => FREE_TEXT_LANGUAGES.has(String(l).toLowerCase())),
  };
  for (const key of ['pattern', 'pattern_inside', 'pattern_not', 'pattern_not_inside']) {
    if (args[key] !== undefined) checkCodePattern(args[key], key, ctx);
  }
  for (const key of ['patterns', 'pattern_either']) {
    if (args[key] !== undefined) checkOperatorList(args[key], key, ctx);
  }
}

/** newCustomRuleId, the size caps and the trivial detection checks: everything create_ast_custom_rule can check without a request. */
export function validateCustomRule(args = {}) {
  const id = newCustomRuleId(args.rule_id);
  if (String(args.message ?? '').length > MAX_RULE_MESSAGE_LENGTH) {
    throw publicError(400, `message may have at most ${MAX_RULE_MESSAGE_LENGTH} characters.`);
  }
  if ((args.languages || []).length > MAX_RULE_LANGUAGES) {
    throw publicError(400, `languages may list at most ${MAX_RULE_LANGUAGES} languages.`);
  }
  const tooBig = RULE_SIZED_FIELDS.filter((key) => args[key] !== undefined
    && JSON.stringify(args[key]).length > MAX_RULE_FIELD_LENGTH);
  if (tooBig.length) {
    throw publicError(400, `${tooBig.join(', ')} may have at most ${MAX_RULE_FIELD_LENGTH} characters each (as JSON).`);
  }
  checkDetection(args);
  return id;
}

export async function createAstCustomRule(execute, args = {}) {
  const companyId = args.company_id;
  const id = validateCustomRule(args);

  const input = {
    companyId,
    id,
    languages: args.languages,
    message: args.message,
    severity: args.severity,
    pattern: args.pattern,
    patterns: args.patterns,
    patternEither: args.pattern_either,
    patternInside: args.pattern_inside,
    patternNot: args.pattern_not,
    patternNotInside: args.pattern_not_inside,
    patternRegex: args.pattern_regex,
    patternNotRegex: args.pattern_not_regex,
    metadata: args.metadata,
    fix: args.fix,
  };
  for (const key of Object.keys(input)) if (input[key] === undefined) delete input[key];

  const before = await fetchRuleData(execute, companyId, null);
  // The platform accepts any language name, so flag the ones no catalog rule uses.
  const known = new Set(buildRuleState(before)
    .flatMap((r) => r.languages.map((l) => String(l).toLowerCase())));
  const unknownLanguages = (args.languages || []).filter((l) => !known.has(String(l).toLowerCase()));
  // A company-level mode left by an earlier rule with this id applies to the new one.
  const leftover = toMode(modesOf(before?.company?.config).get(id));

  const data = await run(execute, CREATE_RULE_MUTATION, { input }, { companyId });
  const payload = data?.createAstCustomRule;
  rejectOnPayloadErrors(payload?.errors, 'The platform rejected the custom rule. Nothing was created.');
  const rule = parseJson(payload?.rule);
  if (!rule) throw publicError(502, 'The platform did not return the created rule.');

  const disabled = leftover === 'DISABLED';
  const result = {
    created: true,
    rule: {
      id: rule.id ?? id,
      severity: rule.severity ?? args.severity,
      languages: rule.languages ?? args.languages,
      mode: disabled ? 'DISABLED' : 'ENABLED',
      definition: rule.definition,
    },
    notes: [disabled
      ? 'The rule was created disabled at company level.'
      : 'The rule is enabled at company level and runs from the next scan of every asset that inherits the company SAST settings.'],
  };
  const warnings = [];
  if (disabled) {
    warnings.push(`A company setting left by an earlier rule with the id ${id} disables this one. Enable it with set_ast_rules_mode if it should run.`);
  }
  if (unknownLanguages.length) {
    warnings.push(`No rule in the catalog uses ${unknownLanguages.join(', ')}. The platform does not validate languages: check the spelling against the Semgrep language names, or the rule will never run.`);
  }
  if (warnings.length) result.warnings = warnings;
  return result;
}

/**
 * Asset scan configs that set their own SAST rule modes (overriddenModules includes "sast").
 * Unlike the capped listings elsewhere, a partial result here would leave a disabled setting
 * behind, so more pages than the cap is an error, raised before anything is written.
 */
async function sastOverrides(execute, companyId) {
  const found = [];
  let totalPages = 1;
  for (let page = 1; page <= Math.min(totalPages, MAX_SCAN_CONFIG_PAGES); page += 1) {
    const data = await run(execute, SCAN_CONFIGS_QUERY, { companyId, page, perPage: SCAN_CONFIGS_PER_PAGE }, { companyId });
    const list = data?.scanConfigs;
    for (const c of list?.collection || []) {
      // Only asset configs: deleteAstCustomRule handles the company level on its own.
      if (c.asset?.id != null && (c.overriddenModules || []).includes('sast')) {
        found.push({ assetId: c.asset.id, branchId: c.branch?.id ?? null });
      }
    }
    totalPages = Number(list?.metadata?.totalPages) || 1;
  }
  if (totalPages > MAX_SCAN_CONFIG_PAGES) {
    throw publicError(409, `The company has more than ${MAX_SCAN_CONFIG_PAGES * SCAN_CONFIGS_PER_PAGE} AST scan configs, too many to check every asset for a setting that disables this rule. Nothing was changed.`);
  }
  return found;
}

/**
 * Deleting a custom rule leaves its mode entries in the company and asset configurations, and a
 * "disabled" entry applies again to a later rule created with the same id (checked against the
 * production API). So every level that disabled the rule is set back to enabled first. Branch
 * profiles are only reported: their override path was not verified.
 */
export async function deleteAstCustomRule(execute, args = {}) {
  const companyId = args.company_id;
  const rules = await loadRuleState(execute, companyId, null);
  // A Conviso rule id passed as is must be refused as such, not turned into "custom.<id>".
  const given = String(args.rule_id ?? '').trim();
  const rule = rules.find((r) => r.id === given) ?? rules.find((r) => r.id === customRuleId(given));
  const id = rule?.id ?? customRuleId(given);
  if (!rule) throw publicError(404, `Custom rule '${id}' not found in the AST rule catalog of this company. Find the ids with get_ast_rules (custom=true).`);
  if (!rule.custom) throw publicError(400, `'${id}' is a Conviso rule, not a custom one, and cannot be deleted. Disable it with set_ast_rules_mode instead.`);

  const reenable = async (assetId) => {
    const input = { companyId, config: { sast: { policy: { rules: [{ id, mode: PLATFORM_MODE.ENABLED }] } } } };
    if (assetId != null) input.assetId = assetId;
    const data = await run(execute, UPDATE_CONFIG_MUTATION, { input }, { companyId });
    rejectOnPayloadErrors(data?.updateAstConfig?.errors, 'The platform rejected re-enabling the rule before deleting it. Nothing was deleted.');
  };

  // Read before the first write, so a failure here leaves everything as it was.
  const overrides = await sastOverrides(execute, companyId);
  const reenabled = [];
  const warnings = [];
  try {
    if (rule.mode === 'DISABLED') {
      await reenable(null);
      reenabled.push({ level: 'company' });
    }
    for (const { assetId, branchId } of overrides) {
      if (branchId != null) {
        warnings.push(`Asset ${assetId} has a branch profile (branch ${branchId}) with its own SAST settings. If it disabled this rule, that setting stays and applies again to a future rule with the same id.`);
      }
    }
    // An asset config comes merged with the company's, so it is read after the company write:
    // an asset that only inherited "disabled" then reads "report" and is left alone. Reads run a
    // few at a time so a company with many assets does not outlast the client's timeout.
    const assetIds = overrides.filter((o) => o.branchId == null).map((o) => o.assetId);
    const assetModes = await mapLimit(assetIds, ASSET_READS_IN_PARALLEL, async (assetId) => {
      const data = await run(execute, ASSET_RULE_MODE_QUERY, { companyId, assetId }, { companyId });
      return modesOf(data?.astConfig?.config).get(id);
    });
    for (const [i, assetId] of assetIds.entries()) {
      if (assetModes[i] === PLATFORM_MODE.DISABLED) {
        await reenable(assetId);
        reenabled.push({ level: 'asset', asset_id: Number(assetId) });
      }
    }

    const data = await run(execute, DELETE_RULE_MUTATION, { input: { companyId, ruleId: id } }, { companyId });
    const payload = data?.deleteAstCustomRule;
    rejectOnPayloadErrors(payload?.errors, 'The platform rejected the deletion.');
    if (payload?.success !== true) throw publicError(502, 'The platform did not confirm the deletion.');
  } catch (err) {
    // The rule still exists, but where it was disabled it now runs: say where.
    if (reenabled.length) err.publicData = { ...err.publicData, rule_id: id, reenabled_before_failure: reenabled };
    throw err;
  }

  const result = { deleted: true, rule_id: id };
  if (reenabled.length) {
    result.reenabled_before_delete = reenabled;
    result.notes = ['The rule was enabled again where it was disabled before deleting it, so that setting does not carry over to a future rule created with the same id.'];
  }
  if (warnings.length) result.warnings = warnings;
  return result;
}
