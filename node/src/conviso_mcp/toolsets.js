// Which tools a server offers. Clients that load every tool definition up front send all of
// them to the model with every message, so a user who only reads, or only works with some
// areas of the Platform, can leave the rest out. Every tool is offered unless the
// environment says otherwise.
//
//   CONVISO_MCP_TOOLSETS=issues,projects   only these groups (core is always on)
//   CONVISO_MCP_READ_ONLY=true             leave out every tool that writes
//   CONVISO_MCP_ALWAYS_LOAD=get_issues,... Claude Code loads these tools up front instead
//                                          of behind its tool search (_meta anthropic/alwaysLoad)

export const TOOLSETS = {
  core: ['get_companies', 'get_company_info', 'get_company_id_from_object', 'get_today_date'],
  issues: ['get_issue', 'get_issues', 'get_top_vulnerabilities', 'change_issue_status', 'create_source_code_vulnerability'],
  projects: ['get_projects', 'get_project', 'get_project_types', 'get_project_statuses', 'create_project'],
  requirements: [
    'get_requirements', 'get_requirement', 'get_project_requirements', 'get_project_requirement_activities',
    'get_activity_attachments', 'read_activity_attachment',
  ],
  assets: ['get_asset', 'get_assets', 'get_branches', 'create_asset', 'get_applications', 'get_application'],
  scans: ['get_scan_histories', 'get_asset_scans_count', 'get_sbom_components', 'run_dast'],
  metrics: ['get_mttr_over_time', 'get_overall_risk_score_history'],
  dashboards: [
    'get_custom_dashboard_catalog', 'get_custom_dashboards', 'get_custom_dashboard',
    'create_custom_dashboard', 'update_custom_dashboard',
  ],
  ast_rules: ['get_ast_rules', 'set_ast_rules_mode', 'create_ast_custom_rule', 'delete_ast_custom_rule'],
  tickets: ['get_tickets', 'get_ticket', 'create_ticket'],
  users: ['get_users'],
  timeline: ['get_object_timeline'],
  pentest: ['get_pentest_artifacts', 'get_pentest_artifact', 'get_pentest_execution', 'trigger_pentest', 'create_pentest_artifact'],
  threat_model: ['get_threat_model_artifacts', 'get_threat_model_artifact'],
  mutations: ['list_mutations', 'describe_mutation', 'execute_mutation'],
  // Offered on stdio only: uploads read files from the user's computer.
  uploads: ['upload_attachment'],
};

// Read-only helpers that exist only to prepare execute_mutation.
const WRITE_HELPERS = new Set(['list_mutations', 'describe_mutation']);

const TOOLSET_OF = new Map(Object.entries(TOOLSETS).flatMap(([set, names]) => names.map((n) => [n, set])));

const listOf = (value) => String(value || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);

function truthy(value) {
  return ['1', 'true', 'yes', 'on'].includes(String(value || '').trim().toLowerCase());
}

/** The tool filter the environment asks for, and what in it was not understood. */
export function toolFilterFromEnv(env = process.env) {
  const warnings = [];
  const requested = listOf(env.CONVISO_MCP_TOOLSETS);
  let sets = null; // null: every set
  if (requested.length && !requested.includes('all')) {
    sets = new Set(['core']);
    for (const name of requested) {
      if (TOOLSETS[name]) sets.add(name);
      else warnings.push(`unknown toolset "${name}" in CONVISO_MCP_TOOLSETS (known: ${Object.keys(TOOLSETS).join(', ')})`);
    }
  }
  const readOnly = truthy(env.CONVISO_MCP_READ_ONLY);
  const alwaysLoad = new Set(listOf(env.CONVISO_MCP_ALWAYS_LOAD));
  for (const name of alwaysLoad) {
    if (!TOOLSET_OF.has(name)) warnings.push(`unknown tool "${name}" in CONVISO_MCP_ALWAYS_LOAD`);
  }

  return {
    readOnly,
    warnings,
    allows(name, { write = false } = {}) {
      if (readOnly && (write || WRITE_HELPERS.has(name))) return false;
      if (!sets) return true;
      return sets.has(TOOLSET_OF.get(name));
    },
    alwaysLoad: (name) => alwaysLoad.has(name),
  };
}

export function toolsetOf(name) {
  return TOOLSET_OF.get(name);
}
