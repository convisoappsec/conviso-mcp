import axios from 'axios';
import https from 'node:https';
import * as F from './filters.js';
import { buildMutationQuery } from './mutations.js';
import { listActivityAttachments, readActivityAttachment } from './attachments.js';
import { UPLOAD_TIMEOUT_MS, multipartBody, uploadAttachment, uploadIssueEvidence } from './uploads.js';
import { getObjectTimeline } from './timeline.js';
import {
  createCustomDashboard,
  getCustomDashboard,
  getCustomDashboardCatalog,
  listCustomDashboards,
  updateCustomDashboard,
} from './custom_dashboards.js';
import {
  createAstCustomRule,
  deleteAstCustomRule,
  getAstRules,
  setAstRulesMode,
} from './ast_rules.js';

/** Drop only undefined/null keys, keeping false/0/'' so intentional values survive. */
function compact(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined && v !== null) out[k] = v;
  }
  return out;
}

// --- Curated mutation input builders (pure; exported for tests) ---------------
// Each maps snake_case tool arguments to the GraphQL <Name>Input shape and supports
// an optional `extra` object spread in for any input field not in the curated signature.

export function buildChangeIssueStatusInput(a = {}) {
  return { input: compact({ id: a.issue_id, status: a.status, reason: a.reason, ...(a.extra || {}) }) };
}

export function buildSourceCodeVulnerabilityInput(a = {}) {
  return {
    input: compact({
      title: a.title,
      description: a.description,
      solution: a.solution,
      category: a.category,
      patterns: a.patterns,
      reference: a.reference,
      impactLevel: a.impact_level ?? 'MEDIUM',
      probabilityLevel: a.probability_level ?? 'MEDIUM',
      severity: a.severity,
      summary: a.summary ?? '',
      impactDescription: a.impact_description ?? '',
      stepsToReproduce: a.steps_to_reproduce ?? '',
      compromisedEnvironment: a.compromised_environment,
      status: a.status ?? 'DRAFT',
      assetId: a.asset_id,
      projectId: a.project_id,
      codeSnippet: a.code_snippet,
      fileName: a.file_name,
      firstLine: a.first_line,
      vulnerableLine: a.vulnerable_line,
      source: a.source,
      sink: a.sink,
      branchId: a.branch_id,
      ...(a.extra || {}),
    }),
  };
}

export function buildCreateProjectInput(a = {}) {
  return {
    input: compact({
      companyId: a.company_id,
      typeId: a.type_id,
      label: a.label,
      goal: a.goal,
      scope: a.scope,
      startDate: a.start_date,
      endDate: a.end_date,
      // Platform quirk: requirement/checklist IDs are called "playbooks" on this input.
      playbooksIds: a.requirement_ids,
      assetsIds: a.asset_ids,
      ...(a.extra || {}),
    }),
  };
}

export const ASSET_TYPES = ['repository', 'fqdn', 'api'];
const PLATFORM_ASSET_TYPE = { fqdn: 'domain', api: 'api' };
const ASSET_TYPE_LABEL = { fqdn: 'FQDN', api: 'API' };
const ASK_FOR_ASSET_TYPE = 'Ask the user whether it is a repository, an FQDN or an API before creating it; do not infer the type.';

function invalidInput(message) {
  const error = new Error(message);
  error.status = 400;
  error.publicMessage = message;
  return error;
}

const CREATABLE_PLATFORM_ASSET_TYPES = ['domain', 'api'];
const CREATE_ASSET_FIELDS = ['companyId', 'name', 'url', 'assetType', 'repoUrl'];

export function assertAssetTypeChosen(input) {
  if (input !== undefined && (input === null || typeof input !== 'object' || Array.isArray(input))) {
    throw invalidInput('createAsset variables must be an object with the input fields.');
  }
  const { assetType, repoUrl } = input || {};
  const type = String(assetType || '').trim().toLowerCase();
  if (CREATABLE_PLATFORM_ASSET_TYPES.includes(type) && !repoUrl) return;
  if (!type && repoUrl) return;
  throw invalidInput(`createAsset needs assetType "domain" (FQDN) or "api", or only repoUrl for a repository. ${ASK_FOR_ASSET_TYPE}`);
}

export function buildCreateAssetInput(a = {}) {
  const type = F.normalizeEnum(a.asset_type, ASSET_TYPES, false);
  if (!type) {
    throw invalidInput(`asset_type is required: one of ${ASSET_TYPES.join(', ')}. ${ASK_FOR_ASSET_TYPE}`);
  }
  const extra = a.extra || {};
  const overridden = CREATE_ASSET_FIELDS.find((key) => key in extra);
  if (overridden) {
    throw invalidInput(`Pass ${overridden} through the create_asset arguments, not extra.${overridden}.`);
  }
  const repository = type === 'repository';
  if (repository && !a.repo_url) {
    throw invalidInput('A repository asset needs repo_url, the URL of its source code repository.');
  }
  if (!repository && a.repo_url) {
    throw invalidInput(`repo_url is only for repository assets, not for an ${ASSET_TYPE_LABEL[type]}.`);
  }
  if (!repository && !(a.name && a.url)) {
    throw invalidInput(`An ${ASSET_TYPE_LABEL[type]} asset needs name and url.`);
  }
  return {
    input: compact({
      companyId: a.company_id,
      name: a.name,
      assetType: PLATFORM_ASSET_TYPE[type],
      repoUrl: repository ? a.repo_url : undefined,
      url: a.url,
      description: a.description,
      businessImpact: a.business_impact,
      exploitability: a.exploitability,
      assetsTagList: a.tags,
      ...extra,
    }),
  };
}

export function buildCreateTicketInput(a = {}) {
  return {
    input: compact({
      companyId: a.company_id,
      type: a.type,
      title: a.title,
      description: a.description,
      priority: a.priority,
      impact: a.impact,
      ...(a.extra || {}),
    }),
  };
}

export function buildCreatePentestArtifactInput(a = {}) {
  return {
    input: compact({
      companyId: a.company_id,
      applicationId: a.application_id,
      label: a.label,
      pentestType: a.pentest_type,
      description: a.description,
      scopeText: a.scope_text,
      assigneeEmail: a.assignee_email,
      domains: a.domains,
      inScope: a.in_scope,
      outScope: a.out_scope,
      ...(a.extra || {}),
    }),
  };
}


const GraphQLFieldTemplates = {
  complete_issue: `
        id
        title
        description
        status
        severity
        createdAt
        updatedAt
        category
        patterns
        reference
        permittedStatus
        statusHistory {
            status
            createdAt
        }
        asset {
            id
            name
            company {
                id
            }
        }
        branch {
            id
            name
            default
        }
        project {
            id
            label

            company {
                id
            }
        }
        author {
            id
            name
            email
        }
`,

  complete_issue_with_snippet: null,

  project: `
        id
        pid
        label
        type
        status
        isOpen
        waiting
        isPublic
        createdAt
        updatedAt
        startDate
        endDate
        dueDate
        plannedStartedAt
        estimatedDays
        estimatedHours
        goal
        objective
        scope
        comment
        executiveSummary
        mainRecommendations
        environmentCompromised
        environmentInvaded
        assignedUsers {
            id
            allocatedHours
            createdAt
            updatedAt
            portalUser {
                name
                email
            }
        }
        projectType {
            id
            code
            label
            description
            defaultDuration
        }
        projectScopeUrls {
            id
            url
        }
        requirementsProgress {
            done
            open
            pending
            total
        }
        assets {
            id
            name
        }
        assignedTeams {
            id
            label
        }
        playbooks {
            id
            label
            description
        }

        company {
            id
            label
        }
`
};

GraphQLFieldTemplates.complete_issue_with_snippet = `
    ${GraphQLFieldTemplates.complete_issue}
    ... on FindingInterface {
      severity
      solution
      scanSource
      originalIssueIdFromTool
    }
    ... on VulnerabilityInterface {
      severity
      impactDescription
      solution
      summary
      stepsToReproduce
      impactLevel
      probabilityLevel
      compromisedEnvironment
    }
    ... on DastFinding {
      detail {
        url
        port
        scheme
        method
        request
        response
      }
    }
    ... on WebVulnerability {
      detail {
        url
        port
        scheme
        method
        request
        response
        parameters
      }
    }
    ... on SourceCodeVulnerability {
      detail {
        codeSnippet
        fileName
        vulnerableLine
        firstLine
        source
        sink
      }
    }
    ... on NetworkVulnerability {
      detail {
        address
        port
        protocol
        attackVector
      }
    }
    ... on ScaFinding {
      detail {
        affectedVersion
        package
        patchedVersion
        cve
        cvssScore
        cvssMetric
        fileName
      }
    }
    ... on SastFinding {
      detail {
        codeSnippet
        fileName
        vulnerableLine
        firstLine
      }
    }
    ... on IacFinding {
      detail {
        codeSnippet
        fileName
        vulnerableLine
        firstLine
      }
    }
    ... on SecretFinding {
      detail {
        codeSnippet
        fileName
        vulnerableLine
        firstLine
      }
    }
    ... on ContainerFinding {
      detail {
        affectedVersion
        package
        patchedVersion
        cve
      }
    }
`;

export const ISSUES_QUERY = `
  query GetIssues($companyId: ID!, $pagination: PaginationInput!, $filters: IssuesFiltersInput, $sortOptions: [IssueSortOptionInput!]) {
    issues(companyId: $companyId, pagination: $pagination, filters: $filters, sortOptions: $sortOptions) {
      collection {
        id
        title
        severity
        status
        createdAt
        updatedAt
        sla { state dueAt daysRemaining }
        assignedUsers { name email }
        asset { id name }
        branch { name }
        project { id label company { id } }
      }
      metadata { totalCount totalPages currentPage limitValue }
    }
  }
`;

export function buildIssuesVariables(companyId, page = 1, limit = 10, opts = {}) {
  const {
    severities, statuses, slaStates, createdAfter, createdBefore, assigneeEmails,
    search, projectId, assetIds, issueIds, sortBy, order, extraFilters,
    branchNames, allBranches,
  } = opts;
  let built = F.prune({
    severities: F.normalizeEnumList(severities, F.SEVERITIES),
    statuses: F.normalizeEnumList(statuses, F.ISSUE_STATUSES),
    slaStates: F.normalizeEnumList(slaStates, F.SLA_STATES),
    createdAtRange: F.buildDateRange(createdAfter, createdBefore),
    assigneeEmails: assigneeEmails || [],
    partialTitle: search,
    projectIds: (projectId !== undefined && projectId !== null && projectId !== 0) ? [projectId] : [],
    assetIds: assetIds || [],
    ids: issueIds || [],
    // Without either, the Platform reads a repository asset on its default branch only.
    branchNames: branchNameList(branchNames),
    allBranches: allBranches === true ? true : undefined,
  });
  if (extraFilters) {
    for (const [k, val] of Object.entries(extraFilters)) {
      if (val !== null && val !== undefined) built[k] = val;
    }
  }
  return {
    companyId,
    pagination: { page, perPage: limit },
    filters: built,
    sortOptions: F.buildIssueSortOptions(sortBy, order),
  };
}

/** Branch names as the Platform matches them: exact, so only trimmed and deduplicated. */
export function branchNameList(names) {
  if (!Array.isArray(names)) return [];
  return [...new Set(names.map((n) => String(n ?? '').trim()).filter(Boolean))];
}

export const BRANCHES_QUERY = `
  query GetBranches($companyId: ID!, $assetId: ID, $page: Int, $limit: Int) {
    branches(companyId: $companyId, assetId: $assetId, page: $page, limit: $limit) {
      collection {
        id name default synthetic
        pendingVulnerabilitiesStats { value count }
      }
      metadata { totalCount totalPages currentPage limitValue }
    }
  }
`;

const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NOTIFICATION'];

/**
 * A branch as the tool returns it: pending vulnerabilities as { total, CRITICAL: n, ... }
 * (severities with none left out) instead of a list of { value, count } pairs, and
 * default/synthetic only where true, since they are false on almost every branch.
 */
export function compactBranch(branch) {
  if (!branch || typeof branch !== 'object') return branch;
  const { pendingVulnerabilitiesStats, default: isDefault, synthetic, ...rest } = branch;
  const counts = {};
  for (const stat of pendingVulnerabilitiesStats || []) {
    if (stat?.value && Number(stat.count) > 0) counts[stat.value] = (counts[stat.value] || 0) + Number(stat.count);
  }
  const ordered = Object.keys(counts).sort((a, b) => {
    const ia = SEVERITY_ORDER.indexOf(a);
    const ib = SEVERITY_ORDER.indexOf(b);
    return (ia < 0 ? SEVERITY_ORDER.length : ia) - (ib < 0 ? SEVERITY_ORDER.length : ib);
  });
  const pending = { total: ordered.reduce((sum, key) => sum + counts[key], 0) };
  for (const key of ordered) pending[key] = counts[key];
  return {
    ...rest,
    ...(isDefault === true && { default: true }),
    ...(synthetic === true && { synthetic: true }),
    pending_vulnerabilities: pending,
  };
}

export const ASSETS_QUERY = `
  query ListAssets($companyId: ID!, $page: Int, $limit: Int, $search: AssetsSearch) {
    assets(companyId: $companyId, page: $page, limit: $limit, search: $search) {
      collection {
        id
        name
        assetType
        environment
        audience
        createdAt
        updatedAt
        riskScore { current { value } }
      }
      metadata { totalCount totalPages currentPage limitValue }
    }
  }
`;

const NOT_REPOSITORY_ASSET_TYPES = ['cloud', 'domain', 'api', 'certificate'];

export function assetTypeFilter(assetType) {
  if (assetType === null || assetType === undefined || assetType === '') return {};
  const type = String(assetType).trim().toLowerCase();
  if (type === 'repository') return { notAssetType: NOT_REPOSITORY_ASSET_TYPES };
  if (type === 'fqdn') return { assetType: 'domain' };
  return { assetType: type };
}

export function buildAssetsVariables(companyId, page = 1, limit = 10, opts = {}) {
  const {
    name, search, tags, technology, businessImpact, exploitability, assetType,
    environmentCompromised, coveredByScan, sortBy, order, extraFilters,
  } = opts;
  const s = F.prune({
    name,
    search,
    tags: tags || [],
    technology: technology || [],
    businessImpact: F.normalizeEnumList(businessImpact, F.BUSINESS_IMPACT),
    exploitability: F.normalizeEnumList(exploitability, F.EXPLOITABILITY),
    ...assetTypeFilter(assetType),
    sortBy: F.normalizeEnum(sortBy, F.ASSET_SORT_BY, false),
    order: F.normalizeEnum(order, F.ORDER),
  });
  if (environmentCompromised !== null && environmentCompromised !== undefined) {
    s.environmentCompromised = environmentCompromised;
  }
  if (coveredByScan !== null && coveredByScan !== undefined) {
    s.coveredByScan = coveredByScan;
  }
  if (extraFilters) {
    for (const [k, val] of Object.entries(extraFilters)) {
      if (val !== null && val !== undefined) s[k] = val;
    }
  }
  return { companyId, page, limit, search: s };
}

export function buildTopVulnsVariables(companyId, opts = {}) {
  const {
    severities, statuses, assetIds, assetTags, createdAfter, createdBefore,
  } = opts;
  const fl = F.prune({
    severities: F.normalizeEnumList(severities, F.SEVERITIES),
    statuses: F.normalizeEnumList(statuses, F.ISSUE_STATUSES),
    assetIds: assetIds || [],
    assetTags: assetTags || [],
    createdAtRange: F.buildDateRange(createdAfter, createdBefore),
  });
  const variables = { companyId };
  if (Object.keys(fl).length) variables.filters = fl;
  return variables;
}

export const COMPANIES_QUERY = `
    query companies($page: Int, $limit: Int, $params: CompanySearch, $order: OrderScopesParams, $orderType: OrderParams){
        companies(page: $page, limit: $limit, params: $params, order: $order, orderType : $orderType) {
            collection {
                id
                label
            }
        }
    }
`;

const PROJECTS_QUERY = `
    query projects($page: Int, $limit: Int, $params: ProjectSearch, $sortBy: String, $descending: Boolean){
        projects(page: $page, limit: $limit, params: $params, sortBy: $sortBy, descending : $descending) {
            collection {
                id
                label
                status
                createdAt
                startDate
                endDate
                assignedUsers {
                    portalUser {
                        name
                    }
                }
                projectType {
                    label
                }

                company {
                    id
                }
            }
            metadata {
                totalCount
                totalPages
                currentPage
                limitValue
            }
        }
    }
`;

function projectStatuses(statuses) {
  const valid = F.normalizeEnumList(statuses, F.PROJECT_STATUSES);
  if (valid.length !== (statuses || []).length) {
    throw invalidInput(`statuses must be among ${F.PROJECT_STATUSES.join(', ')}; got ${JSON.stringify(statuses)}.`);
  }
  return valid;
}

export function buildProjectsVariables(companyId, page = 1, limit = 1000, opts = {}) {
  const {
    search, statuses, projectTypes, createdAfter, createdBefore, tags, analystEmails,
    sortBy = 'createdAt', descending = true,
  } = opts;
  const params = F.prune({
    scopeIdEq: companyId,
    labelCont: search,
    projectStatusLabelIn: projectStatuses(statuses),
    projectTypeLabelIn: projectTypes || [],
    createdAtGteq: createdAfter,
    createdAtLteq: createdBefore,
    tags: tags || [],
    assigneeEmails: analystEmails || [],
  });
  return { page, limit, params, sortBy, descending };
}

export function buildProjectRequirementActivitiesVariables(projectId, projectRequirementId, {
  page = 1,
  limit = 10,
  title = '',
  sortBy = 'SORT',
  descending = false,
  attachmentActionsOnly,
  hasAttachments,
} = {}) {
  return {
    page,
    limit,
    sortBy,
    descending,
    historyPagination: { page: 1, perPage: limit },
    attachmentActionsOnly,
    params: compact({
      projectId,
      projectRequirementId,
      title,
      hasAttachments,
    }),
  };
}

// Shared HTTP client: keep-alive reuses the TLS connection across the many sequential
// calls an agent session makes; the timeout stops a hung upstream from hanging a tool
// call (and the MCP client) forever.
const httpClient = axios.create({
  timeout: 30_000,
  httpsAgent: new https.Agent({ keepAlive: true }),
});

const RETRYABLE_STATUS = new Set([429, 502, 503]);
const MCP_WRITE_POLICY_FIELD_MISSING =
  "Field 'enableMcpWrite' doesn't exist on type 'PolicyControls'";

const MCP_WRITE_POLICY_QUERY = `
  query McpWritePolicy($companyId: ID!) {
    company(id: $companyId) {
      policies { enableMcpWrite }
    }
  }
`;

/**
 * Without permission to view users in a company, the Platform does not error on
 * portalUserByCompany: it silently scopes the list down to the caller (HTTP 200).
 * Filters run after that scoping, and company service keys never see themselves,
 * so the filtered page may come back as [caller] or as []. The decision is therefore
 * based on `visibility`, an unfiltered probe of the same scope sent in the same request:
 * if it holds no users or only the caller, the key can't list this company's users.
 * The probe itself is removed from the result to keep it out of the model's context.
 */
export function withScopeWarning(data) {
  const visible = data?.visibility;
  if (!visible) return data;
  const { visibility, ...rest } = data;
  const callerId = data.currentUserProfile?.id;
  const total = visible.metadata?.totalCount;
  const onlyCaller = total === 1 && callerId != null
    && String(visible.collection?.[0]?.id) === String(callerId);
  if (total !== 0 && !onlyCaller) return rest;
  return {
    ...rest,
    warning: "Without filters, the Platform returned no users or only the caller's own user for this company. "
      + 'The caller probably lacks permission to view users here, so this result (including an empty search) '
      + "is not the company's user list.",
  };
}

// The Platform's session cookie, the one the browser sends after a login. It is how the
// Conviso chat calls the tools on behalf of a user who is signed in to the Platform.
export const SESSION_COOKIE_NAME = '_convisoappsec_session_id';

// RFC 6265 cookie-octet: no controls, whitespace, DQUOTE, comma, semicolon or backslash.
// Anything else could close the cookie and smuggle another one into the header.
const COOKIE_VALUE = /^[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]+$/;

export function isValidSessionCookie(value) {
  return typeof value === 'string' && COOKIE_VALUE.test(value);
}

class GraphQLClient {
  // credentials: an API key string (the stdio and store installs), or
  // { apiKey, sessionCookie, source }. A session wins when both are given, the same order
  // the chat has always used. source says where an API key came from ('env' for
  // CONVISO_API_KEY, 'header' for X-Api-Key), so an auth error points at the right place.
  // options.appUrl: the base of the Platform links the tools return; the endpoint's origin
  // when not given.
  constructor(endpoint, credentials = {}, { appUrl } = {}) {
    const { apiKey = '', sessionCookie = '', source = 'env' } =
      typeof credentials === 'string' ? { apiKey: credentials } : (credentials || {});
    this.endpoint = endpoint;
    this.appBaseUrl = appUrl;
    // Per client, and so per caller: in HTTP mode every request builds its own client
    // with its own credentials, and one user's catalog must not answer another's call.
    this.catalogCache = new Map();
    this.headers = {
      'Content-Type': 'application/json',
      // So the Platform answers as an API (a 401) instead of sending a browser to sign in.
      Accept: 'application/json',
    };
    if (sessionCookie) {
      if (!isValidSessionCookie(sessionCookie)) {
        throw new Error('Invalid session cookie');
      }
      this.headers.Cookie = `${SESSION_COOKIE_NAME}=${sessionCookie}`;
      this.authMode = 'session';
    } else if (apiKey) {
      this.headers['X-Api-Key'] = `${apiKey}`;
      this.authMode = 'api_key';
      this.apiKeySource = source;
    } else {
      this.authMode = 'none';
    }
  }

  // What to tell the caller about a 401 (bad or expired credentials) or a 403 (valid
  // credentials, no permission), depending on which credentials the request carried.
  authHint(status) {
    if (this.authMode === 'none') {
      return 'Authentication failed: no credentials were sent. Set CONVISO_API_KEY, or send X-Api-Key or X-Conviso-Session in HTTP mode.';
    }
    if (status === 403) {
      return this.authMode === 'session'
        ? 'The signed-in user does not have permission for this in the Conviso Platform.'
        : "The API key's user does not have permission for this in the Conviso Platform.";
    }
    if (this.authMode === 'session') {
      return 'Authentication failed: the Conviso Platform session expired or is no longer valid. Sign in to the Platform again.';
    }
    return this.apiKeySource === 'header'
      ? 'Authentication failed: the Conviso Platform rejected the API key sent in X-Api-Key. Check that it is valid and not revoked.'
      : 'Authentication failed: check that CONVISO_API_KEY is set to a valid Conviso Platform API key.';
  }

  async execute(query, variables = {}) {
    // Queries are idempotent — retry a transient failure once. Mutations never retry.
    const isRead = /^\s*query\b/i.test(query);
    try {
      return await this.#post(query, variables);
    } catch (err) {
      const transient = RETRYABLE_STATUS.has(err.status) || err.code === 'ECONNRESET';
      if (!isRead || !transient) throw err;
      await new Promise((r) => setTimeout(r, 300));
      return this.#post(query, variables);
    }
  }

  async assertMcpWriteEnabled(companyId) {
    if (companyId === undefined || companyId === null) {
      const error = new Error('Could not determine company for MCP write policy check');
      error.status = 400;
      throw error;
    }
    let data;
    try {
      data = await this.execute(MCP_WRITE_POLICY_QUERY, { companyId });
    } catch (error) {
      // Older backends do not expose the policy field yet. Their effective default is
      // enabled, matching the backend default once the field becomes available.
      const fieldNotDeployed = error.graphqlErrors?.some((message) =>
        message.startsWith(MCP_WRITE_POLICY_FIELD_MISSING));
      if (fieldNotDeployed) return;
      throw error;
    }
    if (!data?.company) {
      const error = new Error(`Could not read the MCP write policy of company ${companyId}`);
      error.status = 403;
      error.publicMessage = error.message;
      throw error;
    }
    const policies = data.company.policies;
    if (policies == null) return;
    if (policies.enableMcpWrite !== true) {
      const error = new Error(`MCP write operations are disabled by company ${companyId} policy`);
      error.status = 403;
      // Explicitly safe to return to the MCP caller. Other upstream errors stay sanitized.
      error.publicMessage = error.message;
      error.authHint = `Enable MCP write operations in the policy controls for company ${companyId}`;
      throw error;
    }
  }

  async getCompanyIdFromObject(objectType, objectId) {
    // This is deliberately an object inventory, not a mutation inventory. It gives the
    // model an explicit read step when a user supplies an entity ID but no company ID.
    const lookups = {
      issue: {
        query: 'issue(id: $id) { asset { company { id } } }',
        companyId: (data) => data?.issue?.asset?.company?.id,
      },
      asset: {
        query: 'asset(id: $id) { company { id } }',
        companyId: (data) => data?.asset?.company?.id,
      },
      project: {
        query: 'project(id: $id) { company { id } }',
        companyId: (data) => data?.project?.company?.id,
      },
      pentest_artifact: {
        query: 'pentestArtifact(id: $id) { company { id } }',
        companyId: (data) => data?.pentestArtifact?.company?.id,
      },
      pentest_execution: {
        query: 'pentestExecution(id: $id) { project { company { id } } }',
        companyId: (data) => data?.pentestExecution?.project?.company?.id,
      },
      threat_model_artifact: {
        query: 'threatModelArtifact(id: $id) { company { id } }',
        companyId: (data) => data?.threatModelArtifact?.company?.id,
      },
      // The assessment copilot reports back holding a run id and nothing else.
      // Without this the callbacks are unreachable for any caller that does not
      // already know the company, which is a caller that did not need to ask.
      program_copilot_run: {
        query: 'programAssessmentCopilotRun(id: $id) { company { id } }',
        companyId: (data) => data?.programAssessmentCopilotRun?.company?.id,
      },
    };
    const lookup = lookups[objectType];
    if (!lookup) {
      const error = new Error(`Unsupported object type '${objectType}'`);
      error.status = 400;
      throw error;
    }
    const data = await this.execute(`
      query CompanyFromObject($id: ID!) {
        ${lookup.query}
      }
    `, { id: objectId });
    const companyId = lookup.companyId(data);
    if (companyId === undefined || companyId === null) {
      const error = new Error(`Could not find a company for ${objectType} '${objectId}'`);
      error.status = 404;
      throw error;
    }
    return { object_type: objectType, object_id: objectId, company_id: Number(companyId) };
  }

  /**
   * A mutation that carries files (uploads.js), as a GraphQL multipart request. Never
   * retried, like every mutation. files: [{ at: 'variables.input.archive', file }].
   */
  async executeMultipart(query, variables, files) {
    // Without the JSON Content-Type: axios writes the multipart one, with its boundary.
    const { 'Content-Type': _json, ...headers } = this.headers;
    return this.#send(multipartBody(query, variables, files), headers, {
      timeout: UPLOAD_TIMEOUT_MS,
      maxBodyLength: Infinity,
    });
  }

  async #post(query, variables) {
    return this.#send({ query, variables }, this.headers);
  }

  async #send(payload, headers, options = {}) {
    const session = this.authMode === 'session';
    let response;
    try {
      response = await httpClient.post(this.endpoint, payload, {
        headers,
        // An expired session may be answered with a redirect to the sign-in page. Followed,
        // the POST turns into a GET of an HTML page with a 200; not followed, it is a 3xx
        // we can report as the expired session it is.
        ...(session ? { maxRedirects: 0 } : {}),
        ...options,
      });
    } catch (err) {
      if (err.response) {
        let status = err.response.status;
        if (session && status >= 300 && status < 400) status = 401;
        const e = new Error('GraphQL request failed');
        e.status = status;
        if (status === 401 || status === 403) e.authHint = this.authHint(status);
        throw e;
      }

      if (err.code === 'ECONNREFUSED') {
        const e = new Error('Upstream service unavailable');
        e.status = 503;
        throw e;
      }

      if (err.code === 'ETIMEDOUT' || err.code === 'ECONNABORTED') {
        const e = new Error('Upstream request timeout');
        e.status = 504;
        throw e;
      }

      throw err;
    }

    // A GraphQL answer is a JSON object with data or errors. Anything else (an HTML page,
    // most likely the sign-in page) must not reach the tool as an empty result.
    const body = response.data;
    if (!body || typeof body !== 'object' || !('data' in body || 'errors' in body)) {
      const e = new Error('Unexpected response from the Conviso Platform');
      if (session) {
        e.status = 401;
        e.authHint = this.authHint(401);
      } else {
        e.status = 502;
      }
      throw e;
    }

    if (response.data?.errors) {
      const messages = response.data.errors.map((x) => x?.message).filter(Boolean);
      const e = new Error('GraphQL error');
      e.status = 400;
      // Validation/field errors about the caller's own request — safe and useful to surface
      // so the model can correct the input (e.g. a missing required mutation field).
      e.graphqlErrors = messages;
      // Kept internal: only callers that know an error family (custom_dashboards.js reads
      // extensions.code / details) decide what of it may reach the MCP caller.
      const extensions = response.data.errors.map((x) => x?.extensions).filter((x) => x && typeof x === 'object');
      if (extensions.length) e.graphqlExtensions = extensions;
      throw e;
    }

    return response.data.data;
  }

  async getIssues(companyId, opts = {}) {
    const variables = buildIssuesVariables(companyId, opts.page || 1, opts.limit || 10, opts);
    return this.execute(ISSUES_QUERY, variables);
  }

  async get_issue_by_id(issue_id, return_snippets = false) {
    let query = `
        query GetIssue($id: ID!) {
            issue(id: $id) {
                %s
            }
        }
        `;
    query = query.replace('%s', return_snippets ? GraphQLFieldTemplates.complete_issue_with_snippet : GraphQLFieldTemplates.complete_issue);
    const variables = { id: issue_id };
    return this.execute(query, variables);
  }

  async get_companies(page = 1, limit = 10, search = '', label_eq = null) {
    const params = F.prune({ labelCont: search, labelEq: label_eq });
    const variables = { page, limit, params };
    return this.execute(COMPANIES_QUERY, variables);
  }

  async get_projects(company_id, page = 1, limit = 1000, search = '', opts = {}) {
    const variables = buildProjectsVariables(company_id, page, limit, { search, ...opts });
    return this.execute(PROJECTS_QUERY, variables);
  }

  async get_project_types(search = null) {
    const query = `
      query GetProjectTypes($page: Int, $limit: Int, $params: ProjectTypeSearch) {
        projectTypes(page: $page, limit: $limit, params: $params) {
          collection { id code label description defaultDuration }
          metadata { totalCount totalPages currentPage limitValue }
        }
      }`;
    const params = search ? { labelCont: search } : undefined;
    return this.execute(query, { page: 1, limit: 100, params });
  }

  async get_project_statuses() {
    const query = `
      query GetProjectStatuses($page: Int, $limit: Int) {
        projectStatuses(page: $page, limit: $limit) {
          collection { id label isInitial }
          metadata { totalCount }
        }
      }`;
    return this.execute(query, { page: 1, limit: 100 });
  }

  async get_project_by_id(project_id) {
    const query = `
        query GetProject($id: ID!) {
            project(id: $id) {
                ${GraphQLFieldTemplates.project}
            }
        }
        `;
    const variables = { id: project_id };
    return this.execute(query, variables);
  }

  async get_company_by_id(company_id) {
    const query = `
        query Company($id: ID!) {
        company(id: $id) {
            id
            label
            sid
            brandUrl
            brandId
            brandFilename
            brandSize
            customFeatures
            integrations
            createdAt
            updatedAt
            configured
            companyPlan {
            name
            id
            }
        }
        }
        `;
    const variables = { id: company_id };
    return this.execute(query, variables);
  }

  async get_assets_by_company(company_id, page = 1, limit = 10, opts = {}) {
    const variables = buildAssetsVariables(company_id, page, limit, opts);
    return this.execute(ASSETS_QUERY, variables);
  }

  async get_asset_by_id(asset_id) {
    const query = `
        query asset($id: ID!) {
            asset(id: $id) {
                id
                name
                assetType
                businessImpact
                architectureType
                technologies
                environment
                audience
                description
                createdAt
                updatedAt
                company {
                    id
                }
                riskScore{
                    current{
                        value
                    }
                }
                defaultBranch {
                    id
                    name
                }
            }
        }
        `;
    const variables = { id: asset_id };
    return this.execute(query, variables);
  }

  async get_branches(company_id, { assetId, page = 1, limit = 30 } = {}) {
    const data = await this.execute(BRANCHES_QUERY, { companyId: company_id, assetId, page, limit });
    const list = data?.branches;
    if (Array.isArray(list?.collection)) list.collection = list.collection.map(compactBranch);
    return data;
  }

  async get_top_vulnerabilities(company_id, opts = {}) {
    const query = `
        query TopVulnerabilities($companyId: ID!, $filters: TopVulnerabilitiesFiltersInput) {
            topVulnerabilities(companyId: $companyId, filters: $filters) {
                affectedAssetsCount
                criticalCount
                highCount
                lowCount
                mediumCount
                title
                totalCount
            }
        }
        `;
    const variables = buildTopVulnsVariables(company_id, opts);
    return this.execute(query, variables);
  }

  async get_mttr_over_time(company_id, start_date, end_date, severities = null, statuses = null, asset_ids = null, asset_tags = null) {
    const query = `
        query MttrOverTime($companyId: ID!, $params: FilterParams!) {
            mttrOverTime(companyId: $companyId, params: $params) {
                all
                critical
                dates
                high
                low
                medium
                notification
            }
        }
        `;
    const variables = {
      companyId: company_id,
      params: {
        startDate: start_date,
        endDate: end_date,
        severities: severities || ["NOTIFICATION", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        statuses: statuses || ["CREATED", "DRAFT", "IDENTIFIED", "IN_PROGRESS", "AWAITING_VALIDATION", "FIX_ACCEPTED", "RISK_ACCEPTED", "FALSE_POSITIVE", "SUPPRESSED"],
        assetIds: asset_ids || [],
        assetTags: asset_tags || []
      }
    };
    return this.execute(query, variables);
  }

  async get_overall_risk_score_history(company_id) {
    const query = `
        query OverallRiskScoreHistory($companyId: ID!) {
            overallRiskScoreHistory(companyId: $companyId) {
                company {
                    id
                    label
                }
                current {
                    date
                    value
                }
                differenceFromLast {
                    date
                    value
                }
            }
        }
        `;
    const variables = { companyId: company_id };
    return this.execute(query, variables);
  }

  // --- Mutations -------------------------------------------------------------

  // Generic engine: run any catalogued mutation. Builds the GraphQL document from the
  // SDL-derived catalog (whitelist) and executes it. `variables` is typically { input }.
  async executeMutation(name, variables = {}, returnFields = null) {
    const built = buildMutationQuery(name, variables, returnFields);
    if (name === 'createAsset') assertAssetTypeChosen(built.variables.input);
    return this.execute(built.query, built.variables);
  }

  // Curated shortcuts for the most common writes (thin wrappers over executeMutation).
  // evidence_files: local files sent to storage first and attached to this status change.
  async change_issue_status(a = {}, deps = {}) {
    if (!Array.isArray(a.evidence_files) || !a.evidence_files.length) {
      return this.executeMutation('changeIssueStatus', buildChangeIssueStatusInput(a));
    }
    const blobs = await uploadIssueEvidence(this, a.issue_id, a.evidence_files, deps);
    const extra = { ...(a.extra || {}) };
    extra.evidenceBlobSignedIds = [...(extra.evidenceBlobSignedIds || []), ...blobs.map((b) => b.id)];
    const result = await this.executeMutation('changeIssueStatus', buildChangeIssueStatusInput({ ...a, extra }));
    return { ...result, evidence_uploaded: blobs.map(({ filename, size }) => ({ filename, size })) };
  }

  async upload_attachment(a = {}, deps = {}) {
    return uploadAttachment(this, a, deps);
  }

  async create_source_code_vulnerability(a = {}) {
    return this.executeMutation('createSourceCodeVulnerability', buildSourceCodeVulnerabilityInput(a));
  }

  async create_project(a = {}) {
    return this.executeMutation('createProject', buildCreateProjectInput(a));
  }

  async create_asset(a = {}) {
    return this.executeMutation('createAsset', buildCreateAssetInput(a));
  }

  async create_ticket(a = {}) {
    return this.executeMutation('createTicket', buildCreateTicketInput(a));
  }

  // --- Curated DAST / AI-Pentest shortcuts ----------------------------------
  async run_dast(a = {}) {
    return this.executeMutation('startConvisoDast', { input: compact({ assetId: a.asset_id, ...(a.extra || {}) }) });
  }

  async trigger_pentest(a = {}) {
    return this.executeMutation('createPentestExecution', { input: compact({ artifactId: a.artifact_id, ...(a.extra || {}) }) });
  }

  async create_pentest_artifact(a = {}) {
    return this.executeMutation('createPentestArtifact', buildCreatePentestArtifactInput(a));
  }

  // --- Read queries (curated) ------------------------------------------------
  async get_tickets(company_id, { page = 1, limit = 25, search, sort_by, descending, params } = {}) {
    const query = `
      query GetTickets($companyId: ID!, $page: Int, $limit: Int, $sortBy: String, $descending: Boolean, $params: TicketSearch) {
        tickets(companyId: $companyId, page: $page, limit: $limit, sortBy: $sortBy, descending: $descending, params: $params) {
          collection { id title type status priority impact createdAt updatedAt createdBy { name email } assignee { name email } }
          metadata { totalCount totalPages currentPage limitValue }
        }
      }`;
    const p = compact({ search, ...(params || {}) });
    return this.execute(query, { companyId: company_id, page, limit, sortBy: sort_by, descending, params: Object.keys(p).length ? p : undefined });
  }

  async get_ticket(company_id, ticket_id) {
    const query = `
      query GetTicket($companyId: ID!, $id: ID!) {
        ticket(companyId: $companyId, id: $id) {
          id title description type status priority impact createdAt updatedAt
          createdBy { name email } assignee { name email }
        }
      }`;
    return this.execute(query, { companyId: company_id, id: ticket_id });
  }

  async get_requirements(scope_id, { page = 1, limit = 25, search, filters } = {}) {
    if (search) filters = { ...(filters || {}), label: search };
    const query = `
      query GetRequirements($scopeId: Int!, $pagination: BasePaginationInput!, $filters: RequirementsFilterInput) {
        requirements(scopeId: $scopeId, pagination: $pagination, filters: $filters) {
          collection { id label description global createdAt updatedAt }
          metadata { totalCount totalPages currentPage limitValue }
        }
      }`;
    return this.execute(query, { scopeId: scope_id, pagination: { page, perPage: limit }, filters });
  }

  async get_requirement(company_id, requirement_id) {
    const query = `
      query GetRequirement($companyId: ID!, $id: ID!) {
        requirement(companyId: $companyId, id: $id) {
          id label description global createdAt updatedAt
        }
      }`;
    return this.execute(query, { companyId: company_id, id: requirement_id });
  }

  async get_project_requirements(project_id) {
    const query = `
      query GetProjectRequirements($projectId: ID!) {
        projectRequirements(projectId: $projectId) {
          id label description createdAt updatedAt
        }
      }`;
    return this.execute(query, { projectId: project_id });
  }

  async get_project_requirement_activities(project_id, project_requirement_id, options = {}) {
    const query = `
      query GetProjectRequirementActivities(
        $page: Int
        $limit: Int
        $sortBy: ActivitySortByEnum
        $descending: Boolean
        $historyPagination: PaginationInput!
        $attachmentActionsOnly: Boolean
        $params: ActivitiesSearch!
      ) {
        activities(page: $page, limit: $limit, params: $params, sortBy: $sortBy, descending: $descending) {
          collection {
            id title status permittedStatus description reference updatedAt reason attachmentsCount
            history(pagination: $historyPagination, attachmentActionsOnly: $attachmentActionsOnly) {
              metadata { totalCount }
            }
            portalUser { avatarUrl email name }
            check { description id label }
            assignedUsers { avatarUrl name email }
          }
          metadata { currentPage limitValue totalCount totalPages }
        }
      }`;
    return this.execute(
      query,
      buildProjectRequirementActivitiesVariables(project_id, project_requirement_id, options),
    );
  }

  // --- Activity evidence files and object timelines (logic in attachments.js / timeline.js)
  async get_activity_attachments(project_id, activity_id) {
    return listActivityAttachments((q, v) => this.execute(q, v), project_id, activity_id);
  }

  async read_activity_attachment(args = {}, deps = {}) {
    return readActivityAttachment((q, v) => this.execute(q, v), args, deps);
  }

  async get_object_timeline(args = {}) {
    return getObjectTimeline((q, v) => this.execute(q, v), args);
  }

  // --- Metrics Studio custom dashboards (logic in custom_dashboards.js) -----
  get appUrl() {
    return this.appBaseUrl || new URL(this.endpoint).origin;
  }

  async get_custom_dashboard_catalog(args = {}) {
    return getCustomDashboardCatalog((q, v) => this.execute(q, v), args, { cache: this.catalogCache });
  }

  async get_custom_dashboards(args = {}) {
    return listCustomDashboards((q, v) => this.execute(q, v), args, { appUrl: this.appUrl });
  }

  async get_custom_dashboard(args = {}) {
    return getCustomDashboard((q, v) => this.execute(q, v), args, { appUrl: this.appUrl });
  }

  async create_custom_dashboard(args = {}) {
    return createCustomDashboard((q, v) => this.execute(q, v), args, { appUrl: this.appUrl, cache: this.catalogCache });
  }

  async update_custom_dashboard(args = {}) {
    return updateCustomDashboard((q, v) => this.execute(q, v), args, { appUrl: this.appUrl, cache: this.catalogCache });
  }

  // --- Conviso AST rules (logic in ast_rules.js) ---------------------------
  async get_ast_rules(args = {}) {
    return getAstRules((q, v) => this.execute(q, v), args);
  }

  async set_ast_rules_mode(args = {}) {
    return setAstRulesMode((q, v) => this.execute(q, v), args);
  }

  async create_ast_custom_rule(args = {}) {
    return createAstCustomRule((q, v) => this.execute(q, v), args);
  }

  async delete_ast_custom_rule(args = {}) {
    return deleteAstCustomRule((q, v) => this.execute(q, v), args);
  }

  async get_applications(company_id, search = null) {
    const query = `
      query GetApplications($companyId: ID!, $search: String) {
        applications(companyId: $companyId, search: $search) {
          id name description url riskScore assetsCount createdAt updatedAt
        }
      }`;
    return this.execute(query, { companyId: company_id, search });
  }

  async get_application(company_id, application_id) {
    const query = `
      query GetApplication($companyId: ID!, $id: ID!) {
        application(id: $id, companyId: $companyId) {
          id name description url riskScore assetsCount createdAt updatedAt
          assets { id name }
        }
      }`;
    return this.execute(query, { companyId: company_id, id: application_id });
  }

  async get_scan_histories(company_id, { assetIds, page = 1, limit = 25, filters, sortOptions, branchNames } = {}) {
    const query = `
      query GetScanHistories($companyId: ID!, $assetIds: [ID!], $pagination: PaginationInput!, $filters: ScansHistoriesFiltersInput, $sortOptions: [ScansHistoriesSortOptionInput!]) {
        scanHistories(companyId: $companyId, assetIds: $assetIds, pagination: $pagination, filters: $filters, sortOptions: $sortOptions) {
          collection { id status integration createdAt durationInSeconds createdVulnerabilityCount closedVulnerabilityCount importedVulnerabilityCount failureReason asset { id name } branch { name } }
          metadata { totalCount totalPages currentPage limitValue }
        }
      }`;
    const names = branchNameList(branchNames);
    const scanFilters = names.length ? { ...(filters || {}), branchNames: names } : filters;
    return this.execute(query, { companyId: company_id, assetIds, pagination: { page, perPage: limit }, filters: scanFilters, sortOptions });
  }

  async get_asset_scans_count(company_id) {
    const query = `
      query GetAssetScansCount($companyId: ID!) {
        assetScansCount(companyId: $companyId) { assetsWithScans assetsWithoutScans consideredScans }
      }`;
    return this.execute(query, { companyId: company_id });
  }

  async get_sbom_components(company_id, { page = 1, limit = 25, search, branchId } = {}) {
    const query = `
      query GetSbomComponents($companyId: ID!, $page: Int, $limit: Int, $search: SbomComponentSearchInput) {
        sbomComponents(companyId: $companyId, page: $page, limit: $limit, search: $search) {
          collection { id name version technology packageManager license issuesBySeverity asset { id name } branch { name } createdAt updatedAt }
          metadata { totalCount totalPages currentPage limitValue }
        }
      }`;
    // Without branchId the Platform shows each asset's default branch.
    const sbomSearch = branchId !== undefined && branchId !== null ? { ...(search || {}), branchId } : search;
    return this.execute(query, { companyId: company_id, page, limit, search: sbomSearch });
  }

  async get_pentest_artifacts(company_id, { page = 1, limit = 25, search, assigneeEmail, pentestType, applicationId } = {}) {
    const query = `
      query GetPentestArtifacts($companyId: ID!, $pagination: BasePaginationInput!, $search: String, $assigneeEmail: String, $pentestType: String, $applicationId: ID) {
        pentestArtifacts(companyId: $companyId, pagination: $pagination, search: $search, assigneeEmail: $assigneeEmail, pentestType: $pentestType, applicationId: $applicationId) {
          collection { id label description pentestType createdAt updatedAt useScheduling scheduledAt executionsCount assignee { name email } application { id name } latestExecution { id status runNumber vulnerabilitiesCount createdAt } }
          metadata { totalCount totalPages currentPage limitValue }
        }
      }`;
    return this.execute(query, { companyId: company_id, pagination: { page, perPage: limit }, search, assigneeEmail, pentestType, applicationId });
  }

  async get_pentest_artifact(artifact_id) {
    const query = `
      query GetPentestArtifact($id: ID!) {
        pentestArtifact(id: $id) {
          id label description pentestType scopeText inScope outScope domains createdAt updatedAt useScheduling scheduledAt
          assignee { name email } application { id name }
          executions { id status runNumber vulnerabilitiesCount createdAt }
        }
      }`;
    return this.execute(query, { id: artifact_id });
  }

  async get_pentest_execution(execution_id) {
    const query = `
      query GetPentestExecution($id: ID!) {
        pentestExecution(id: $id) {
          id status kind triggerKind runNumber startedAt finishedAt durationSeconds
          vulnerabilitiesCount severityBreakdown nodeCount retestFixedCount retestTotalCount
          project { id label } pentestArtifact { id label } triggeredBy { name email }
        }
      }`;
    return this.execute(query, { id: execution_id });
  }

  async get_threat_model_artifacts(company_id, { page = 1, limit = 25, search, assigneeEmail, hasVersion } = {}) {
    const query = `
      query GetThreatModelArtifacts($companyId: ID!, $pagination: BasePaginationInput!, $search: String, $assigneeEmail: String, $hasVersion: Boolean) {
        threatModelArtifacts(companyId: $companyId, pagination: $pagination, search: $search, assigneeEmail: $assigneeEmail, hasVersion: $hasVersion) {
          collection { id label description scopeText createdAt updatedAt assignee { name email } latestVersion { id version createdAt } }
          metadata { totalCount totalPages currentPage limitValue }
        }
      }`;
    return this.execute(query, { companyId: company_id, pagination: { page, perPage: limit }, search, assigneeEmail, hasVersion });
  }

  async get_users(company_id, { page = 1, limit = 25, search, activeOnly } = {}) {
    const query = `
      query GetUsers($companyId: ID!, $page: Int!, $limit: Int!, $params: PortalUserSearch) {
        currentUserProfile { id }
        visibility: portalUserByCompany(companyId: $companyId, page: 1, limit: 2, params: {}) {
          collection { id }
          metadata { totalCount }
        }
        portalUserByCompany(companyId: $companyId, page: $page, limit: $limit, params: $params) {
          collection {
            id name email blocked inactive kind createdAt updatedAt
            profile(companyId: $companyId) { name }
            teams(companyId: $companyId) { id label profiles { name } }
          }
          metadata { totalCount totalPages currentPage limitValue }
        }
      }`;
    // `params` must always be sent (even as {}), here and on the `visibility` alias:
    // Resolvers::PortalUserByCompany#resolve has no default for it and raises ArgumentError otherwise.
    const params = F.prune({ search, activeOnly });
    const data = await this.execute(query, { companyId: company_id, page, limit, params });
    return withScopeWarning(data);
  }

  async get_threat_model_artifact(artifact_id) {
    const query = `
      query GetThreatModelArtifact($id: ID!) {
        threatModelArtifact(id: $id) {
          id label description scopeText createdAt updatedAt
          assignee { name email }
          versions { id version createdAt diagramType scopeText notes }
        }
      }`;
    return this.execute(query, { id: artifact_id });
  }
}

export { GraphQLClient };
