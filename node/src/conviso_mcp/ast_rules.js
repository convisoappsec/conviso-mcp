/**
 * Conviso AST rules: list, enable/disable, create and delete the SAST rules of a company.
 *
 * The rule catalog (astRulesInfo) gives each rule's languages and severity. Whether a rule runs
 * lives in the AST configuration (astConfig, sast.policy.rules[].mode), which the platform
 * resolves in layers: global defaults, then the company, then a GitHub organization
 * (integrationId), then an asset (assetId), then a branch of it (assetId + branchId).
 * updateAstConfig merges the rules it receives by id into the level it is sent to, so the tools
 * send only the rules they change. Checked against the platform:
 *   - mode accepts only "report" (shown as Enabled in the platform) and "disabled";
 *   - a lower level's mode wins over the ones above it for that rule; the level keeps following
 *     the ones above for every other rule;
 *   - sast.enabled false switches SAST off for that level: no rule runs, whatever its mode;
 *   - updateAstConfig accepts rule ids that do not exist and stores them, so ids are checked
 *     against the catalog before any write;
 *   - deleting a custom rule leaves its mode entries behind, and a "disabled" entry applies again
 *     to a later rule created with the same id (see deleteAstCustomRule);
 *   - custom rule ids must start with "custom."; the platform does not validate languages nor the
 *     rule itself (see validateCustomRule);
 *   - the mutations report validation failures in their payload `errors`, not as GraphQL errors.
 */

export const RULE_MODES = ['ENABLED', 'DISABLED'];
export const CUSTOM_RULE_SEVERITIES = ['low', 'medium', 'high', 'critical'];
export const CUSTOM_RULE_PREFIX = 'custom.';
export const DEFAULT_RULES_LIMIT = 50;
export const MAX_RULES_LIMIT = 100;
// Platform limit for a stored rule id, prefix included (AstV2::CustomRuleValidator): the length
// an existing id may have.
export const MAX_STORED_RULE_ID_LENGTH = 255;
// Limit for a new custom rule id, prefix included: the platform stores ids up to 255 characters,
// but a rule whose id has more than 250 never runs.
export const MAX_RULE_ID_LENGTH = 250;
// The platform refuses ids containing ".rules." with only "invalid id format".
const RESERVED_ID_PART = '.rules.';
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
  findings: 'A mode change makes the next scan a full scan, and that scan closes the findings the disabled rule reported as FIX_ACCEPTED, as if they had been fixed, though the code did not change.',
  sastOff: (level) => `SAST is switched off for this ${level}: no rule runs, whatever its mode, until SAST is enabled again in the AST settings on the platform.`,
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

// An asset's configuration, or with branchId one of its branches'.
export const ASSET_RULE_MODE_QUERY = `
  query AstAssetConfig($companyId: ID!, $assetId: ID!, $branchId: ID) {
    astConfig(companyId: $companyId, assetId: $assetId, branchId: $branchId, includeCustomRules: true) { config }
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
  const data = await fetchRuleData(execute, companyId, assetId);
  const rules = buildRuleState(data, { assetId });
  const sastOn = sastEnabled(assetId == null ? data?.company?.config : data?.asset?.config);
  const filtered = rules.filter((r) => matches(r, args));
  const count = (list, pred) => list.filter(pred).length;
  return {
    level: levelOf(assetId),
    sast_enabled: sastOn,
    // Named like the other lists: compactResult keeps an empty collection, so no match reads as none.
    collection: filtered.slice((page - 1) * limit, page * limit),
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
    notes: [assetId == null ? NOTES.company : NOTES.asset, ...(sastOn ? [] : [NOTES.sastOff(levelOf(assetId))])],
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
    throw publicError(400, `rule_id has ${id.length} characters with the ${CUSTOM_RULE_PREFIX} prefix; a rule with more than ${MAX_RULE_ID_LENGTH} is stored but never runs.`);
  }
  if (!RULE_ID_BODY.test(id.slice(CUSTOM_RULE_PREFIX.length))) {
    throw publicError(400, `rule_id may use only letters, digits, dots, hyphens and underscores, starting with a letter or digit after the ${CUSTOM_RULE_PREFIX} prefix, e.g. python.print-detection.`);
  }
  if (id.includes(RESERVED_ID_PART)) {
    throw publicError(400, `rule_id may not contain "${RESERVED_ID_PART}": the platform reserves it and refuses the id. Use another word, e.g. python.print-detection.`);
  }
  return id;
}

// --- Custom rule validation -------------------------------------------------------
//
// The platform stores a custom rule without validating it as a Semgrep rule, and the scanner
// reads every rule of the company from one config. A rule Semgrep/Opengrep rejects as invalid
// config (exit 7 or 8) stops the whole run, so the valid rules next to it report nothing either.
// So what Opengrep 1.30.2 is known to reject is refused here, before any request. A pattern
// that does not parse only drops its own rule, and is left to the platform and the scanner.

// The language names Opengrep 1.30.2 accepts in `languages` (`opengrep show supported-languages`:
// the keys of semgrep-interfaces lang.json, plus the extended languages of Xlang.ml), lowercase.
export const SEMGREP_LANGUAGES = new Set([
  'apex', 'bash', 'sh', 'c', 'cairo', 'circom', 'clojure', 'cpp', 'c++', 'crystal', 'csharp', 'c#',
  'dart', 'dockerfile', 'docker', 'ex', 'elixir', 'go', 'golang', 'hack', 'html', 'java', 'js',
  'javascript', 'json', 'jsonnet', 'julia', 'kt', 'kotlin', 'lisp', 'lua', 'move_on_sui',
  'move_on_aptos', 'ocaml', 'php', 'promql', 'proto', 'protobuf', 'proto3', 'python2', 'python3',
  'py', 'python', 'ql', 'r', 'ruby', 'rust', 'scala', 'scheme', 'solidity', 'sol', 'swift', 'tf',
  'hcl', 'terraform', 'ts', 'typescript', 'vb', 'vue', 'xml', 'yaml',
  'generic', 'spacegrep', 'aliengrep', 'regex', 'none',
]);

/** A language name as the scanner reads it: trimmed, lowercase. */
function languageKey(language) {
  return String(language ?? '').trim().toLowerCase();
}

function checkLanguages(languages, where) {
  const unknown = languages.filter((l) => !SEMGREP_LANGUAGES.has(languageKey(l)));
  if (unknown.length) {
    throw publicError(400, `${where} has ${unknown.map((l) => JSON.stringify(l)).join(', ')}, which the scanner does not support. A rule with an unknown language stops the whole scan, so nothing was sent. Use Semgrep language names, e.g. python, javascript, typescript, java, go, csharp, generic.`);
  }
}

// The top-level detection fields: a rule takes exactly one of them.
const DETECTION_FIELDS = ['pattern', 'patterns', 'pattern_either', 'pattern_regex'];
// The top-level narrowing fields and the operator each becomes inside `patterns`: Semgrep applies
// them only there, and ignores them silently next to a top-level pattern.
const NARROWING_FIELDS = {
  pattern_inside: 'pattern-inside',
  pattern_not_inside: 'pattern-not-inside',
  pattern_not: 'pattern-not',
  pattern_not_regex: 'pattern-not-regex',
};

// The operators a `patterns` item may use.
const PATTERNS_OPERATORS = new Set([
  'pattern', 'patterns', 'pattern-either', 'pattern-inside', 'pattern-not', 'pattern-not-inside',
  'pattern-regex', 'pattern-not-regex', 'metavariable-regex', 'metavariable-pattern',
  'metavariable-comparison', 'metavariable-type', 'metavariable-analysis', 'focus-metavariable',
]);
// The operators a `pattern-either` item may use: negations and metavariable conditions belong in
// a `patterns` list.
const EITHER_OPERATORS = new Set(['pattern', 'patterns', 'pattern-either', 'pattern-inside', 'pattern-regex']);
// Real operators the scanner rejects, whatever their content.
const REJECTED_OPERATORS = {
  'metavariable-name': 'Opengrep rejects metavariable-name, and the whole scan stops',
};
// Operators whose value is code in the rule's language (not a regex, not a nested object).
const CODE_OPERATORS = new Set(['pattern', 'pattern-inside', 'pattern-not', 'pattern-not-inside']);
const REGEX_OPERATORS = new Set(['pattern-regex', 'pattern-not-regex']);
// The pattern keys of a metavariable-pattern, which takes exactly one.
const METAVARIABLE_PATTERN_KEYS = ['pattern', 'patterns', 'pattern-either', 'pattern-regex'];
// Every key each metavariable-* operator takes (Opengrep's rule_schema_v1.yaml). An unknown key
// may run at first, but when any rule of the company has a parse error, Opengrep checks them
// all against that schema, and one it rejects stops the scan.
const METAVARIABLE_KEYS = {
  'metavariable-regex': ['metavariable', 'regex', 'constant-propagation'],
  'metavariable-comparison': ['metavariable', 'comparison', 'strip', 'base'],
  'metavariable-type': ['metavariable', 'type', 'types', 'language'],
  'metavariable-analysis': ['metavariable', 'analyzer'],
  'metavariable-pattern': ['metavariable', 'language', ...METAVARIABLE_PATTERN_KEYS],
};
// Nested in a metavariable-* operator, these names stop the scan unless they are in lower case.
const EXTENDED_LANGUAGES = new Set(['generic', 'regex', 'none', 'spacegrep', 'aliengrep']);
const ANALYZERS = ['entropy', 'entropy_v2', 'redos'];
// Rules in these languages take regexes only: `pattern` anywhere in one stops the scan.
const REGEX_ONLY_LANGUAGES = new Set(['regex', 'none']);
const CLOSERS = { ')': '(', ']': '[', '}': '{' };
// Languages where the bracket check is skipped: free-text languages, whose patterns are not code,
// and markup and config languages, where a bracket may be plain text (<a>:)</a>, RUN echo :)).
// An unbalanced bracket only drops its own rule, so the check is not worth a valid rule refused.
const NO_BRACKET_CHECK_LANGUAGES = new Set([
  'generic', 'spacegrep', 'aliengrep', 'regex', 'none',
  'html', 'xml', 'dockerfile', 'docker', 'yaml', 'json',
]);
// The ways a pattern may be read. A quote or a slash is not a delimiter in every language (a Rust
// lifetime 'a, a JavaScript regex /[(]/ next to a division), so a pattern is refused only when
// every reading finds unbalanced brackets.
const READINGS = [
  { quotes: '"\'`', slashes: false },
  { quotes: '"`', slashes: false },
  { quotes: '"\'`', slashes: true },
  { quotes: '"`', slashes: true },
];

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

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

/** Optional keys: when present, Semgrep checks their type, and a wrong one stops the scan. */
function checkOptional(value, key, where, valid, expected) {
  if (value[key] !== undefined && !valid(value[key])) throw publicError(400, `${where}.${key} must be ${expected}.`);
}
const isText = (v) => typeof v === 'string' && v.trim() !== '';

function checkNestedLanguage(value, where) {
  if (value.language === undefined) return;
  if (typeof value.language !== 'string' || value.language !== value.language.trim()) {
    throw publicError(400, `${where}.language must be a language name, without spaces around it.`);
  }
  checkLanguages([value.language], `${where}.language`);
  const lower = languageKey(value.language);
  if (EXTENDED_LANGUAGES.has(lower) && value.language !== lower) {
    throw publicError(400, `${where}.language must be written in lower case: "${lower}".`);
  }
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

function checkRegex(regex, where) {
  if (typeof regex !== 'string' || !regex) {
    throw publicError(400, `${where} must be a regular expression, as a non-empty string.`);
  }
}

function requireString(value, key, where) {
  if (typeof value?.[key] !== 'string' || !value[key].trim()) {
    throw publicError(400, `${where} needs ${key}, as a non-empty string.`);
  }
}

/** A metavariable-* operator: an object with the keys Semgrep requires for it. */
function checkMetavariable(key, value, where, ctx) {
  if (!isObject(value)) {
    throw publicError(400, `${where} must be an object, e.g. {"metavariable": "$X", ...}.`);
  }
  const unknown = Object.keys(value).filter((k) => !METAVARIABLE_KEYS[key].includes(k));
  if (unknown.length) {
    throw publicError(400, `${where} has keys Semgrep does not accept there, which can stop the whole scan. It takes only ${METAVARIABLE_KEYS[key].join(', ')}.`);
  }
  if (key === 'metavariable-comparison') {
    requireString(value, 'comparison', where);
    checkOptional(value, 'metavariable', where, isText, 'a string');
    checkOptional(value, 'strip', where, (v) => typeof v === 'boolean', 'true or false');
    checkOptional(value, 'base', where, Number.isInteger, 'an integer');
    return;
  }
  requireString(value, 'metavariable', where);
  if (key === 'metavariable-regex') {
    checkRegex(value.regex, `${where}.regex`);
    checkOptional(value, 'constant-propagation', where, (v) => typeof v === 'boolean', 'true or false');
  } else if (key === 'metavariable-analysis') {
    requireString(value, 'analyzer', where);
    checkOptional(value, 'analyzer', where, (v) => ANALYZERS.includes(v), `one of ${ANALYZERS.join(', ')}`);
  } else if (key === 'metavariable-type') {
    if ((value.type === undefined) === (value.types === undefined)) {
      throw publicError(400, `${where} needs type (a string) or types (a list of strings), not both.`);
    }
    checkOptional(value, 'type', where, isText, 'a string: metavariable-type needs type (a string) or types (a list of strings)');
    checkOptional(value, 'types', where, (v) => Array.isArray(v) && v.length > 0 && v.every(isText), 'a list of strings: metavariable-type needs type or types');
    checkNestedLanguage(value, where);
  } else if (key === 'metavariable-pattern') {
    const given = METAVARIABLE_PATTERN_KEYS.filter((k) => value[k] !== undefined);
    if (given.length !== 1) {
      throw publicError(400, `${where} needs exactly one of ${METAVARIABLE_PATTERN_KEYS.join(', ')}.`);
    }
    let inner = ctx;
    if (value.language !== undefined) {
      checkNestedLanguage(value, where);
      inner = { ...ctx, brackets: !NO_BRACKET_CHECK_LANGUAGES.has(languageKey(value.language)) };
    }
    checkOperator(given[0], value[given[0]], `${where}.${given[0]}`, inner);
  }
}

/** One operator and its value, checked recursively. */
function checkOperator(key, value, where, ctx) {
  if (key === 'pattern' && ctx.regexOnly) {
    throw publicError(400, `${where} is not allowed with the languages regex and none, which take regexes only: use pattern_regex, or pattern-regex inside a list.`);
  }
  if (CODE_OPERATORS.has(key)) checkCodePattern(value, where, ctx);
  else if (REGEX_OPERATORS.has(key)) checkRegex(value, where);
  else if (key === 'patterns') checkOperatorList(value, where, ctx, PATTERNS_OPERATORS);
  else if (key === 'pattern-either') checkOperatorList(value, where, ctx, EITHER_OPERATORS);
  else if (key.startsWith('metavariable-')) checkMetavariable(key, value, where, ctx);
}

/** An operator list (patterns, pattern-either): one operator per item, from `allowed`. */
function checkOperatorList(list, where, ctx, allowed) {
  if (!Array.isArray(list) || !list.length) {
    throw publicError(400, `${where} must be a non-empty list of Semgrep operators.`);
  }
  list.forEach((item, i) => {
    const at = `${where}[${i}]`;
    const keys = isObject(item) ? Object.keys(item) : [];
    if (keys.length !== 1) {
      throw publicError(400, `${at} must be an object with exactly one Semgrep operator, e.g. {"pattern-not": "..."}.`);
    }
    const [key] = keys;
    if (REJECTED_OPERATORS[key]) {
      throw publicError(400, `${at} uses "${key}": ${REJECTED_OPERATORS[key]}.`);
    }
    if (!allowed.has(key)) {
      if (PATTERNS_OPERATORS.has(key)) {
        throw publicError(400, `${at} uses "${key}", which Semgrep does not accept inside pattern-either (only ${[...EITHER_OPERATORS].join(', ')}). Put negations and metavariable conditions in a patterns list, next to the pattern-either.`);
      }
      const hyphenated = key.replace(/_/g, '-');
      const hint = allowed.has(hyphenated) ? ` Semgrep operators use hyphens: "${hyphenated}".` : '';
      throw publicError(400, `${at} uses "${key}", which is not a Semgrep operator.${hint}`);
    }
    checkOperator(key, item[key], `${at}.${key}`, ctx);
  });
}

/** The detection fields of create_ast_custom_rule: exactly one detection, then each field. */
function checkDetection(args) {
  const given = DETECTION_FIELDS.filter((key) => args[key] !== undefined);
  if (given.length !== 1) {
    const got = given.length ? ` (got ${given.join(' and ')})` : '';
    throw publicError(400, `Give exactly one of ${DETECTION_FIELDS.join(', ')}${got}. Semgrep rejects a rule with none or more than one, and the whole scan stops. To combine operators, list them in patterns.`);
  }
  const ctx = {
    regexOnly: (args.languages || []).some((l) => REGEX_ONLY_LANGUAGES.has(languageKey(l))),
    brackets: !(args.languages || []).some((l) => NO_BRACKET_CHECK_LANGUAGES.has(languageKey(l))),
  };
  if (args.pattern !== undefined) checkOperator('pattern', args.pattern, 'pattern', ctx);
  if (args.pattern_regex !== undefined) checkRegex(args.pattern_regex, 'pattern_regex');
  if (args.patterns !== undefined) checkOperatorList(args.patterns, 'patterns', ctx, PATTERNS_OPERATORS);
  if (args.pattern_either !== undefined) checkOperatorList(args.pattern_either, 'pattern_either', ctx, EITHER_OPERATORS);
  for (const [key, operator] of Object.entries(NARROWING_FIELDS)) {
    if (args[key] !== undefined) checkOperator(operator, args[key], key, ctx);
  }
}

/**
 * newCustomRuleId, the size caps, the languages and the detection fields: everything
 * create_ast_custom_rule can check without a request.
 */
export function validateCustomRule(args = {}) {
  const id = newCustomRuleId(args.rule_id);
  if (String(args.message ?? '').length > MAX_RULE_MESSAGE_LENGTH) {
    throw publicError(400, `message may have at most ${MAX_RULE_MESSAGE_LENGTH} characters.`);
  }
  const languages = args.languages || [];
  if (languages.length > MAX_RULE_LANGUAGES) {
    throw publicError(400, `languages may list at most ${MAX_RULE_LANGUAGES} languages.`);
  }
  if (!languages.length) throw publicError(400, 'languages must list at least one language.');
  checkLanguages(languages, 'languages');
  const tooBig = RULE_SIZED_FIELDS.filter((key) => args[key] !== undefined
    && JSON.stringify(args[key]).length > MAX_RULE_FIELD_LENGTH);
  if (tooBig.length) {
    throw publicError(400, `${tooBig.join(', ')} may have at most ${MAX_RULE_FIELD_LENGTH} characters each (as JSON).`);
  }
  checkDetection(args);
  return id;
}

/**
 * The detection fields of the createAstCustomRule input. Narrowing fields are folded into
 * `patterns`, the only place Semgrep applies them:
 *   pattern        -> patterns: [{pattern}, ...narrowing]
 *   pattern_either -> patterns: [{pattern-either}, ...narrowing]
 *   pattern_regex  -> patterns: [{pattern-regex}, ...narrowing]
 *   patterns       -> patterns: [...patterns, ...narrowing]
 */
export function detectionInput(args = {}) {
  const narrowing = Object.entries(NARROWING_FIELDS)
    .filter(([key]) => args[key] !== undefined)
    .map(([key, operator]) => ({ [operator]: args[key] }));
  if (!narrowing.length) {
    const input = {
      pattern: args.pattern,
      patterns: args.patterns,
      patternEither: args.pattern_either,
      patternRegex: args.pattern_regex,
    };
    for (const key of Object.keys(input)) if (input[key] === undefined) delete input[key];
    return input;
  }
  let base;
  if (args.patterns !== undefined) base = args.patterns;
  else if (args.pattern_either !== undefined) base = [{ 'pattern-either': args.pattern_either }];
  else if (args.pattern_regex !== undefined) base = [{ 'pattern-regex': args.pattern_regex }];
  else base = [{ pattern: args.pattern }];
  return { patterns: [...base, ...narrowing] };
}

/** Whether SAST runs at the level of this AST configuration; only an explicit false turns it off. */
function sastEnabled(config) {
  return parseJson(config)?.sast?.enabled !== false;
}

export async function createAstCustomRule(execute, args = {}) {
  const companyId = args.company_id;
  const id = validateCustomRule(args);

  const input = {
    companyId,
    id,
    languages: args.languages.map(languageKey),
    message: args.message,
    severity: args.severity,
    ...detectionInput(args),
    metadata: args.metadata,
    fix: args.fix,
  };
  for (const key of Object.keys(input)) if (input[key] === undefined) delete input[key];

  const before = await fetchRuleData(execute, companyId, null);
  // A company-level mode left by an earlier rule with this id applies to the new one.
  const leftover = toMode(modesOf(before?.company?.config).get(id));
  const sastOn = sastEnabled(before?.company?.config);

  const data = await run(execute, CREATE_RULE_MUTATION, { input }, { companyId });
  const payload = data?.createAstCustomRule;
  rejectOnPayloadErrors(payload?.errors, 'The platform rejected the custom rule. Nothing was created.');
  const rule = parseJson(payload?.rule);
  if (!rule) throw publicError(502, 'The platform did not return the created rule.');

  const disabled = leftover === 'DISABLED';
  const notes = [];
  if (disabled) notes.push('The rule was created disabled at company level.');
  else if (sastOn) notes.push('The rule is enabled at company level and runs from the next scan of every asset that inherits the company SAST settings.');
  else notes.push('The rule is enabled at company level.');
  if (!sastOn) notes.push(NOTES.sastOff('company'));
  const result = {
    created: true,
    rule: {
      id: rule.id ?? id,
      severity: rule.severity ?? args.severity,
      languages: rule.languages ?? input.languages,
      mode: disabled ? 'DISABLED' : 'ENABLED',
      definition: rule.definition,
    },
    sast_enabled: sastOn,
    notes,
  };
  if (disabled) {
    result.warnings = [`A company setting left by an earlier rule with the id ${id} disables this one. Enable it with set_ast_rules_mode if it should run.`];
  }
  return result;
}

/**
 * Scan configs that set their own SAST rule modes (overriddenModules includes "sast"), each an
 * asset or a branch of one. Read before the first write of deleteAstCustomRule. Only the first
 * MAX_SCAN_CONFIG_PAGES pages are read; `truncated` says there were more.
 */
async function sastOverrides(execute, companyId) {
  const found = [];
  let totalPages = 1;
  for (let page = 1; page <= Math.min(totalPages, MAX_SCAN_CONFIG_PAGES); page += 1) {
    const data = await run(execute, SCAN_CONFIGS_QUERY, { companyId, page, perPage: SCAN_CONFIGS_PER_PAGE }, { companyId });
    const list = data?.scanConfigs;
    for (const c of list?.collection || []) {
      // deleteAstCustomRule handles the company level on its own.
      if (c.asset?.id != null && (c.overriddenModules || []).includes('sast')) {
        found.push({ assetId: c.asset.id, branchId: c.branch?.id ?? null });
      }
    }
    totalPages = Number(list?.metadata?.totalPages) || 1;
  }
  return { found, truncated: totalPages > MAX_SCAN_CONFIG_PAGES };
}

function levelLabel({ assetId = null, branchId = null } = {}) {
  if (branchId != null) return { level: 'branch', asset_id: Number(assetId), branch_id: Number(branchId) };
  if (assetId != null) return { level: 'asset', asset_id: Number(assetId) };
  return { level: 'company' };
}

function describeLevel({ level, asset_id: assetId, branch_id: branchId }) {
  if (level === 'branch') return `branch ${branchId} of asset ${assetId}`;
  if (level === 'asset') return `asset ${assetId}`;
  return 'company';
}

/**
 * Deleting a custom rule leaves its mode entries in the AST configurations, and a "disabled"
 * entry applies again to a later rule created with the same id (checked against the platform).
 * So the rule is deleted first, then every level that disabled it is set back to "report":
 * updateAstConfig accepts the id after the deletion, and astConfig(includeCustomRules: true)
 * still returns the entries. Deleting first means a failure leaves at worst a stale setting,
 * never a rule someone disabled running again.
 *
 * Levels cleaned: the company, then assets, then branches with their own SAST settings, each
 * read after the level above it was cleaned (a config comes merged with the levels above it).
 * A setting on a GitHub organization (integrationId) is not checked: the platform UI does not set
 * rule modes there.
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

  // Listed before the first write, as the deletion makes the rule unknown to the catalog.
  const { found, truncated } = await sastOverrides(execute, companyId);

  const data = await run(execute, DELETE_RULE_MUTATION, { input: { companyId, ruleId: id } }, { companyId });
  const payload = data?.deleteAstCustomRule;
  rejectOnPayloadErrors(payload?.errors, 'The platform rejected the deletion. Nothing was changed.');
  if (payload?.success !== true) throw publicError(502, 'The platform did not confirm the deletion.');

  const cleared = [];
  const notCleared = [];
  const clear = async (scope) => {
    const input = { companyId, config: { sast: { policy: { rules: [{ id, mode: PLATFORM_MODE.ENABLED }] } } } };
    if (scope.assetId != null) input.assetId = scope.assetId;
    if (scope.branchId != null) input.branchId = scope.branchId;
    try {
      const result = await run(execute, UPDATE_CONFIG_MUTATION, { input }, { companyId });
      if (payloadErrors(result?.updateAstConfig?.errors).length) throw new Error('rejected');
      cleared.push(levelLabel(scope));
    } catch {
      notCleared.push(levelLabel(scope));
    }
  };

  if (rule.mode === 'DISABLED') await clear({});
  const assets = found.filter((o) => o.branchId == null);
  const branches = found.filter((o) => o.branchId != null);
  for (const scopes of [assets, branches]) {
    // Reads run a few at a time so a company with many assets does not outlast the client's timeout.
    const modes = await mapLimit(scopes, ASSET_READS_IN_PARALLEL, async ({ assetId, branchId }) => {
      try {
        const read = await run(execute, ASSET_RULE_MODE_QUERY, { companyId, assetId, branchId }, { companyId });
        return modesOf(read?.astConfig?.config).get(id);
      } catch {
        return null; // unknown: reported as not cleared
      }
    });
    for (const [i, scope] of scopes.entries()) {
      if (modes[i] === null) notCleared.push(levelLabel(scope));
      else if (modes[i] === PLATFORM_MODE.DISABLED) await clear(scope);
    }
  }

  const result = { deleted: true, rule_id: id };
  if (cleared.length) {
    result.cleared_after_delete = cleared;
    result.notes = ['Where the rule was disabled, that setting was set back to enabled after deleting it, so it does not carry over to a future rule created with the same id.'];
  }
  const warnings = [];
  if (notCleared.length) {
    result.not_cleared = notCleared;
    warnings.push(`The rule was deleted, but the setting that may disable it could not be checked or cleared at: ${notCleared.map(describeLevel).join(', ')}. It applies again if a rule with the id ${id} is created: then enable it there with set_ast_rules_mode, or in the platform for a branch.`);
  }
  if (truncated) {
    warnings.push(`The company has more than ${MAX_SCAN_CONFIG_PAGES * SCAN_CONFIGS_PER_PAGE} AST scan configs, and only the first ${MAX_SCAN_CONFIG_PAGES * SCAN_CONFIGS_PER_PAGE} were checked. An asset or branch beyond them that disabled this rule keeps that setting, and it applies again if a rule with the id ${id} is created.`);
  }
  if (warnings.length) result.warnings = warnings;
  return result;
}
