/**
 * Allowlist of the only platform mutations this MCP is permitted to expose.
 *
 * Everything else in the Conviso GraphQL schema is intentionally excluded. The catalog
 * generator (scripts/generate_mutation_catalog.mjs) filters mutations_catalog.json down to
 * exactly this set, so list_mutations / describe_mutation / execute_mutation — and the
 * curated tools — can never reach a mutation outside it.
 *
 * Scope (client-facing capabilities):
 *   1. Issues/Vulnerabilities  create / update / delete / change status (manual only)
 *   2. Assets                  create / update / run DAST
 *   3. Tickets                 create        (read via get_tickets/get_ticket)
 *   4. Projects                create / update / change status / remove (read via get_projects)
 *   5. Requirements            create / update (read via get_requirements/get_requirement)
 *   6. AI-Pentest              artifact / schedule / trigger / retest (read via get_pentest_*)
 *   7. Supply chain            read only  -> get_sbom_components (no mutation)
 *   8. Applications            create / update (read via get_applications/get_application)
 *   9. Scans                   read only  -> get_scan_histories (no mutation)
 *  10. Threat Modeling         create / update / version (read via get_threat_model_*)
 *  11. Metrics Studio          create / update custom dashboards -> DEDICATED_MUTATIONS below
 *  12. AppSec Program          assessment copilot callbacks only (agent reports back)
 *  13. Conviso AST rules       enable / disable rules, create / delete custom rules
 *                              -> DEDICATED_MUTATIONS below
 */
export const ALLOWED_MUTATIONS = [
  // 1. Issues / Vulnerabilities (manual management only — scanner-ingestion mutations excluded)
  'changeIssueStatus',
  'bulkChangeIssueStatus',
  'bulkDeleteIssues',
  'createSourceCodeVulnerability',
  'createWebVulnerability',
  'createNetworkVulnerability',
  'updateSourceCodeVulnerability',
  'updateWebVulnerability',
  'updateNetworkVulnerability',
  'updateIssueAssignee',
  'markIssueAsAnalyzed',

  // 2. Assets (+ run DAST)
  'createAsset',
  'updateAsset',
  'startConvisoDast',

  // 3. Tickets
  'createTicket',

  // 4. Projects
  'createProject',
  'updateProject',
  'updateProjectStatus',
  'bulkUpdateProjectStatus',
  'bulkDeleteProjects',

  // 5. Requirements
  'createOrUpdateRequirement',
  'createProjectRequirement',
  'updateProjectRequirement',

  // 6. AI-Pentest
  'createPentestArtifact',
  'updatePentestArtifact',
  'createPentestExecution',
  'cancelPentestExecution',
  'createPentestRetest',
  'submitPentestRetestResult',

  // 8. Applications
  'createApplication',
  'updateApplication',
  'addApplicationAssets',
  'removeApplicationAssets',

  // 10. Threat Modeling
  'createThreatModelArtifact',
  'createThreatModelArtifactVersion',
  'updateThreatModelArtifact',
  'createThreatModelingRequirements',

  // 12. AppSec Program — the assessment copilot's callbacks.
  //
  // Same shape as submitPentestRetestResult: the agent reports what it produced
  // and nothing else. It cannot create a run, cannot read answers and cannot
  // write one -- a proposal only reaches the assessment after a person accepts
  // it in the UI, which is a separate mutation deliberately left out of here.
  'submitProgramAssessmentSuggestions',
  'failProgramAssessmentCopilotRun',
];

export const WRITE_POLICY_EXEMPT = ['createTicket'];

export const executeMutationNeedsPolicy = (name) => !WRITE_POLICY_EXEMPT.includes(name);

/**
 * Mutations reachable only through their dedicated tools, never through execute_mutation:
 * their input is a whole JSON document (a custom dashboard DefinitionV1) that the tool
 * assembles from the platform catalog, so a generic input engine adds nothing but risk.
 * They are deliberately absent from mutations_catalog.json.
 *
 *   createCustomDashboard  -> create_custom_dashboard  (custom_dashboards.js)
 *   updateCustomDashboard  -> update_custom_dashboard  (custom_dashboards.js)
 *
 * The same holds for the Conviso AST configuration: updateAstConfig takes the whole AST
 * configuration as free JSON (scan timeouts, excludes and every module, not only rules), so it
 * is sent only by the rule tools, which change nothing but rule modes and check the rule ids.
 *
 *   updateAstConfig        -> set_ast_rules_mode, delete_ast_custom_rule  (ast_rules.js)
 *   createAstCustomRule    -> create_ast_custom_rule                      (ast_rules.js)
 *   deleteAstCustomRule    -> delete_ast_custom_rule                      (ast_rules.js)
 */
export const DEDICATED_MUTATIONS = [
  'createCustomDashboard',
  'updateCustomDashboard',
  'updateAstConfig',
  'createAstCustomRule',
  'deleteAstCustomRule',
];
