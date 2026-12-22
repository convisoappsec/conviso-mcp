<img src="node/assets/conviso_banner.png" width="128">

# Conviso MCP Server

This is a **Model Context Protocol (MCP)** server that enables Claude Desktop (or any MCP client) to interact directly with the **Conviso Platform**. With this connector, the AI gains full context regarding your software assets, vulnerabilities, security projects, and risk metrics.

## 🛠 Available Tools (Capabilities)

The server exposes the following tools to the LLM:

| Category | Tool | Description |
| --- | --- | --- |
| **General** | `get_companies` | List companies and associated IDs. |
| **General** | `get_company_info` | Plan details, integrations, and company branding info. |
| **Vulnerabilities** | `get_issues` | List vulnerabilities for a company, filterable by project, asset, branch, severity, status, dates and more. A repository asset is read on its default branch unless `branches` (names) or `all_branches=true` is given; each issue shows its branch. |
| **Vulnerabilities** | `get_issue` | Technical details, including **code snippets** and raw requests/responses, the branch it was found on and the issue's Platform link (`url`). |
| **Vulnerabilities** | `get_top_vulnerabilities` | Risk overview (vulnerability count by severity), on the default branch of repository assets. |
| **Management** | `get_projects` | List active security projects. |
| **Management** | `get_project` | Get specific project in Conviso Platform by project ID, with its Platform link (`url`). |
| **Assets** | `get_assets` | List assets mapped within the platform. |
| **Assets** | `get_asset` | Get asset in Conviso Platform by asset ID, with its default branch when it is a repository. |
| **Assets** | `get_branches` | Branches of a repository asset, with the pending vulnerabilities by severity on each. |
| **Metrics** | `get_mttr_over_time` | Get Mean Time To Resolution (MTTR) metrics over time for a company. Returns resolution times by severity level, on the default branch of repository assets. |
| **Metrics** | `get_overall_risk_score_history` | Get overall risk score history for a company, including current score and difference from last period. |
| **Users** | `get_users` | List the users who have access to a company, including direct access profile and teams (with team profiles). Requires permission to view users in the company. |
| **Tickets**  | `get_tickets` / `get_ticket` | List or fetch support/bug tickets. |
| **Requirements**  | `get_requirements` / `get_requirement` / `get_project_requirements` / `get_project_requirement_activities` | Browse requirements/checklists and the instantiated activities of a requirement within a project. When only the project is known, use `get_project_requirements` first to discover the required `project_requirement_id`. |
| **Evidence files**  | `get_activity_attachments` / `read_activity_attachment` | List the evidence files attached to a requirement activity, then read one: images come back as image content, PDFs as extracted text per page, text files as text. Use `get_project_requirement_activities` with `has_attachments=true` to find activities with files. |
| **History**  | `get_object_timeline` | Change history (who changed what and when) of a project, requirement activity, issue, asset, ticket, threat-model artifact or pentest artifact, normalized to one event format. |
| **Metrics Studio** | `get_custom_dashboard_catalog` / `get_custom_dashboards` / `get_custom_dashboard` | The Metrics Studio catalog (what each metric measures; with `metrics`, how those can be grouped, filtered and shown), and the custom dashboards the API key user can open, with their definition. |
| **Conviso AST** | `get_ast_rules` | The SAST rules Conviso AST runs for a company or an asset (the rule catalog of the AST settings): id, severity, languages, whether each is enabled, and which are custom. |
| **Applications** | `get_applications` / `get_application` | List or fetch applications and their assets. |
| **Scans**  | `get_scan_histories` / `get_asset_scans_count` | Scan execution history (filterable by branch) and coverage counts. |
| **Supply chain**  | `get_sbom_components` | SBOM / dependency components per company, on each repository's default branch or on the branch given in `branch_id`. |
| **AI-Pentest**  | `get_pentest_artifacts` / `get_pentest_artifact` / `get_pentest_execution` | Pentest artifacts, scope and execution results. |
| **Threat Modeling**  | `get_threat_model_artifacts` / `get_threat_model_artifact` | Threat model artifacts and versions. |
| **Utilities** | `get_company_id_from_object` | Resolve the owning company from an issue, asset, project, pentest or threat-model object ID before a write. |
| **Writes — engine**  | `list_mutations` / `describe_mutation` / `execute_mutation` | Discover, describe and run the permitted write operations below. |
| **Writes — Issues**  | `execute_mutation` | Create, update, delete and change status of vulnerabilities/issues. |
| **Writes — Assets**  | `execute_mutation` | Create and update assets; run a DAST scan. |
| **Writes — Tickets**  | `execute_mutation` | Create tickets. |
| **Writes — Projects** | `execute_mutation` | Create, update, change status and remove projects. |
| **Writes — Requirements**  | `execute_mutation` | Create and update requirements. |
| **Writes — AI-Pentest**  | `execute_mutation` | Create artifacts, schedule, trigger executions and retests. |
| **Writes — Applications**  | `execute_mutation` | Create and update applications. |
| **Writes — Threat Modeling**  | `execute_mutation` | Create and update threat-model artifacts and versions. |
| **Writes — Metrics Studio** | `create_custom_dashboard` / `update_custom_dashboard` | Create a custom dashboard from what the customer wants to see, or change one. `dry_run=true` validates and computes every widget without saving. |
| **Writes — Attachments** | `upload_attachment` / `change_issue_status` (`evidence_files`) | Upload files from your computer to a vulnerability, a project or a requirement activity, or attach them as evidence of a vulnerability's status change. stdio only (see [Uploads](#uploads)). |
| **Writes — Conviso AST** | `set_ast_rules_mode` / `create_ast_custom_rule` / `delete_ast_custom_rule` | Enable or disable SAST rules for a company or for one asset, and create or delete the company's custom Semgrep rules. |

## ✍️ Write Operations (Mutations)

Write operations are limited to the client-facing capabilities below — everything else the
platform supports is intentionally not exposed.

Available domains: **Issues/Vulnerabilities** (create/update/delete/change status),
**Assets** (create/update + run DAST), **Tickets** (create), **Projects**
(create/update/status/remove), **Requirements** (create/update), **AI-Pentest**
(artifact/schedule/trigger/retest), **Applications** (create/update), **Threat Modeling**
(create/update/version), **Metrics Studio** (create/update custom dashboards, through their
own tools), **Attachments** (upload files, through their own tools), **Conviso AST**
(enable/disable SAST rules, create/delete custom rules, through their own tools). Supply
chain and Scans are read-only.

Use the discover → describe → execute workflow:

1. `list_mutations({ search: "issue" })` — find the operation you need.
2. `describe_mutation({ name: "changeIssueStatus" })` — get its input fields (required,
   allowed enum values) and the fields returned by default.
3. If only an object ID is known, call `get_company_id_from_object({ object_type: "issue", object_id: 123 })`.
4. `execute_mutation({ company_id: 42, name: "changeIssueStatus", variables: { input: { id: "123", status: "FALSE_POSITIVE", reason: "duplicate" } } })`
   — run it. Optionally pass `return_fields` to override the returned selection set.

**Safety:** these are writes. `execute_mutation` is annotated `destructiveHint: true`, and
delete/bulk/remove/cancel/revoke operations are flagged destructive — MCP clients surface
these for confirmation. Confirm intent before running destructive or bulk operations.
Every mutation tool requires `company_id` so the server can check the company's MCP write
policy. This is a cooperative client-side safeguard against unintended LLM writes, not an
authorization boundary; normal API authorization remains enforced by the Conviso Platform.

### Metrics Studio dashboards

`create_custom_dashboard` builds a Metrics Studio custom dashboard from a description such as
"critical and high vulnerabilities still open, by severity and by team, the MTTR of the last
quarter and the list of overdue ones":

1. `get_custom_dashboard_catalog({ company_id })` lists what each metric measures. Called again
   with `metrics: ["issues.count@1", ...]`, it returns the filters, groupings and visualizations
   those metrics accept, and the values of the dimensions they group by.
2. The model turns each request into a widget: `{ title, metric: "issues.count",
   visualization: "BAR", groupBy: ["severity"], filters: { statuses: ["IDENTIFIED"] } }`.
   Widget keys, each metric's time basis and the 12-column layout are filled in, in the order
   the widgets are given (`size`: `SMALL`, `MEDIUM`, `HALF`, `WIDE` or `FULL`).
3. `dry_run: true` validates and computes every widget without saving, so the model can check
   that each one returns what was asked. A validation error comes back per widget, with the
   path, code and message from the platform. Check both `valid` (definition validation) and
   `preview_succeeded` (every widget returned `READY` or `NO_DATA`) before saving. For an
   existing empty dashboard, the platform cannot preview metadata: `valid` is `null`.
4. Without `dry_run`, the dashboard is saved and the tool returns its id, `lock_version` and link.

To change a dashboard, read it with `get_custom_dashboard`, edit its widgets and send them to
`update_custom_dashboard` with `expected_version` set to the `lock_version` you read. A stale
version is rejected, so edits made in the platform in the meantime are never overwritten.

The dashboard belongs to the API key's user and is private to them: share it from the
Metrics Studio page if other people need it. The user needs the Metrics Studio permission
(create own dashboards) in the company, and the Metrics Studio page has to be enabled for the
company to open the link. The platform allows 12 widgets per dashboard and 50 dashboards per
user in a company.

### Conviso AST rules

The SAST rules Conviso AST runs are listed in the platform under **DevSecOps → Scan Setup →
AST Global Config → SAST → Rules** (company defaults) and in each asset's scan config.

1. `get_ast_rules({ company_id })` lists the rule catalog with each rule's id, severity,
   languages, `mode` (`ENABLED` or `DISABLED`) and `custom`. Filter by `search` (id substring),
   `languages`, `severities`, `mode` and `custom`; results are paginated (max 100 per page) and
   `summary` counts the whole catalog. With `asset_id`, the modes are the ones that apply to that
   asset, and `company_mode` shows where they differ from the company (set on the asset itself or
   on its GitHub organization). `sast_enabled: false` means SAST is switched off at that level,
   so no rule runs whatever its mode.
2. `set_ast_rules_mode({ company_id, rule_ids, mode: "DISABLED" })` disables rules for the
   company defaults, which every asset inherits from its next scan. With `asset_id`, the mode is
   set on that asset only, and the asset keeps it for those rules even when the company changes
   them; to make the asset follow the company again, use **Restore Defaults** in its SAST
   settings on the platform. Rule ids outside the catalog are rejected and nothing is changed.
   The next scan runs in full because the configuration changed, and it closes the findings
   a disabled rule reported as `FIX_ACCEPTED` (fixed), with no change in the code; the rule also
   stops reporting new ones: confirm with the user before disabling.
3. `create_ast_custom_rule({ company_id, rule_id, languages, message, severity, pattern })`
   creates a custom Semgrep rule for the company, enabled for every asset that inherits the
   company settings. The `custom.` prefix is added to `rule_id` when missing, the id may use
   only letters, digits, dots, hyphens and underscores, may not contain `.rules.` (the platform
   refuses it), and may have at most 250 characters with the prefix (the platform stores longer
   ids, up to 255, but those rules never run). Detection takes exactly one of `pattern`, `patterns`,
   `pattern_either` or `pattern_regex`. `pattern_inside`, `pattern_not`, `pattern_not_inside`
   and `pattern_not_regex` narrow it: Semgrep applies them only inside `patterns`, so the tool
   sends them in a `patterns` list together with the detection. The scanner reads every custom
   rule of the company in one run, and a rule it rejects stops that run, so the tool refuses,
   before sending anything, what Opengrep is known to reject: a language it does not support,
   more than one detection field, negations or `metavariable-*` inside `pattern_either`, a
   `pattern` with the languages `regex` or `none` (use `pattern_regex`), a `metavariable-*` operator
   without its required keys, with a wrong type in an optional one or with a key Semgrep does not
   know, and `metavariable-name`.
4. `delete_ast_custom_rule({ company_id, rule_id })` deletes a custom rule. Conviso rules cannot
   be deleted, only disabled. The platform keeps a deleted rule's mode settings, and a disabled
   one would apply again to a future rule created with the same id, so the tool sets the rule
   back to enabled, after the deletion, wherever it was disabled: at company level and on assets
   and branches with their own SAST settings. Deleting first means a failure leaves at most a
   stale setting, never a disabled rule running again; levels it could not clear are listed in
   `not_cleared`. In a company with more than 1,000 AST scan configs only the first 1,000 are
   checked, and the result says so. Settings on a GitHub organization are not checked.

The API key's user needs access to the AST settings of the company.

## 🚀 Installation and Configuration

### Prerequisites

* Node.js 22 or later.
* A Conviso Platform API Key (obtained from your profile settings).
* An MCP-compatible client (e.g., [Claude Desktop](https://claude.ai/download), [Cursor](https://cursor.com/), etc).

### 1. Quick Start (npm — recommended)

The server is published as [`@convisoappsec/mcp`](https://www.npmjs.com/package/@convisoappsec/mcp). No clone needed:

```json
{
  "mcpServers": {
    "conviso": {
      "command": "npx",
      "args": ["-y", "@convisoappsec/mcp"],
      "env": { "CONVISO_API_KEY": "your_api_key_here" }
    }
  }
}
```

Claude Desktop config file location:

* **Linux:** `~/.config/Claude/claude_desktop_config.json`
* **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
* **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

The same JSON works for Cursor (`.cursor/mcp.json`) and other MCP clients.

> **Note:** if your Node is managed by nvm (or `npx` is not on the client's PATH), use absolute
> paths instead: `"command": "/absolute/path/to/node"`, `"args": ["/absolute/path/to/node_modules/@convisoappsec/mcp/src/conviso_mcp/server.js"]`
> after `npm install -g @convisoappsec/mcp`.

### Cursor Marketplace

This repository is also packaged as a Cursor Plugin. The plugin manifest is located at
`.cursor-plugin/plugin.json`, and `mcp.json` starts the published `@convisoappsec/mcp` package.

To use it in Cursor:

1. Install **Conviso Platform** from the Cursor Marketplace (after the plugin is published), or
   import this repository as a plugin/team marketplace entry.
2. Open **Cursor Settings → Plugins → Conviso Platform → Configure**.
3. Set `CONVISO_API_KEY` to your Conviso Platform API key.
4. Reload Cursor if the `conviso` MCP server does not start automatically.

Node.js 22 or newer and `npx` must be available on Cursor's `PATH`.

### 2. Claude Desktop one-click bundle

Download `conviso-mcp-<version>.mcpb` from the [latest GitHub Release](https://github.com/convisoappsec/conviso-mcp/releases),
open it with Claude Desktop, and paste your API key when prompted.

### 3. From source / Docker

```bash
git clone https://github.com/convisoappsec/conviso-mcp.git
cd conviso-mcp/node
npm install
CONVISO_API_KEY=your_api_key_here npm start
```

```bash
docker build -t conviso-mcp-node-image -f node/Dockerfile node/
```

```json
{
  "mcpServers": {
    "conviso": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "--init", "-e", "CONVISO_API_KEY=your_api_key_here", "conviso-mcp-node-image"]
    }
  }
}
```

### HTTP mode

Set `PORT` and the server speaks MCP over Streamable HTTP instead of stdio, at `POST /mcp`
(other paths are served the same way, so a trailing slash or a proxy prefix still works).
It is stateless (every request stands alone) and answers with plain JSON. `GET /healthz`
returns 200 for container probes.

| Variable | Default | What it does |
|---|---|---|
| `PORT` | unset (stdio) | Port for the HTTP mode |
| `CONVISO_MCP_HOST` | every interface, IPv4 and IPv6 | Address to bind. Use `127.0.0.1` when only the same host or pod should reach it |
| `CONVISO_BASE_URL` | `https://app.convisoappsec.com` | Which Conviso Platform the tools read and write, and the base of the links they return (also in stdio mode). Must be https; plain http is accepted only for `localhost`, `127.0.0.1`, `[::1]` and `host.docker.internal` |
| `CONVISO_API_KEY` | unset | Used when a request brings no credentials of its own, unless session auth is on |
| `CONVISO_MCP_ALLOW_SESSION_AUTH` | off | Accept `X-Conviso-Session` (see below). Requires `CONVISO_MCP_HOST` |

A `.env` file in the working directory is read for `CONVISO_API_KEY` and
`CONVISO_MCP_ATTACHMENT_MAX_MB` only. The other variables above must come from the
environment the server is started with: an MCP client launches the server in whatever
project is open, and that project's `.env` must not decide where your API key is sent.

Each request can carry its own identity:

* `X-Api-Key: <api key>`: the tools run as that key's user.
* `X-Conviso-Session: <session cookie value>`: the tools run as the user signed in to the
  Platform with that session. This is how the Conviso chat calls the tools from inside the
  Platform, where the user is already logged in. A session is a full browser login, so it
  is refused with 403 unless the server was started with `CONVISO_MCP_ALLOW_SESSION_AUTH=true`,
  and the server refuses to start with it unless `CONVISO_MCP_HOST` is set. Turn it on only
  where the endpoint is private, such as a sidecar bound to `127.0.0.1`.

Send one or the other, never both; a header sent empty is refused with 400. With neither,
`CONVISO_API_KEY` is used, except on a server that accepts sessions: it serves many users,
so a request that names none of them runs with no credentials.

Requests from a browser page on another site (an `Origin` that is not this machine) are
refused. When `CONVISO_MCP_HOST` is a loopback address, so is any request whose `Host` is
not `localhost`, `127.0.0.1` or `[::1]`, which blocks DNS rebinding.

```bash
PORT=3333 CONVISO_MCP_HOST=127.0.0.1 CONVISO_API_KEY=your_api_key_here npm start

curl -s http://127.0.0.1:3333/mcp \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_companies","arguments":{}}}'
```

The HTTP mode offers no tool that reads files from the machine it runs on: no
`upload_attachment`, and no `evidence_files` in `change_issue_status`. A path would name a
file on the server, not one of the user's.

`node scripts/dump_tools.mjs` prints the `tools/list` result as JSON, the exact tool list a
stdio client is offered; with `--http`, the list the HTTP mode offers, which is what the chat
gets. `node scripts/dump_tools.mjs [--http] <file>` writes it to that file instead, and only
once the list arrived.

### The Conviso chat sidecar

The Conviso chat ([cvs-agent-chat](https://github.com/convisoappsec/cvs-agent-chat)) runs
this server in HTTP mode as a sidecar in its own pod, so a tool changed here reaches the
chat with no change there. Deploys follow the platform-backend flow, driven by pull requests:

1. A feature branch goes into `staging` through a PR (`tests.yml` runs on it).
2. The merge runs `pre-release.yml`: it builds `node/Dockerfile` into an image tagged with
   the commit SHA, pushes it to the staging ECR, points the `conviso-mcp` sidecar in
   `k8s_clusters_state`'s `apps/staging/cvs-agent-chat/deploy.yml` at it (Argo CD rolls the
   chat's pod) and scans the image. `create_pull_request_to_main.yml` opens the
   `staging` → `main` PR.
3. Merging that PR runs `production.yml`, which does the same for production.

Only changes to what goes into the image (`node/src`, `package.json`, the lockfile,
`Dockerfile`) deploy: each deploy restarts the chat's pod and the conversations open on it.
Store releases (npm, `.mcpb`, Cursor) are separate and keep their own `vX.Y.Z` tags.

### Fewer tokens per message

Clients that load every tool definition up front (Claude Desktop, Cursor and most others) send
all of them to the model with every message. These variables, also in the Claude Desktop
bundle settings, leave out what a user does not need:

| Variable | Default | Effect |
| --- | --- | --- |
| `CONVISO_MCP_READ_ONLY` | off | `true` leaves out every tool that writes (and `list_mutations`/`describe_mutation`): 40 tools instead of 57, about 40% fewer definition tokens |
| `CONVISO_MCP_TOOLSETS` | all | Comma-separated groups to offer: `issues`, `projects`, `requirements`, `assets`, `scans`, `metrics`, `dashboards`, `ast_rules`, `tickets`, `users`, `timeline`, `pentest`, `threat_model`, `mutations`, `uploads`. `core` (companies, today's date, company of an object) is always on |
| `CONVISO_MCP_ALWAYS_LOAD` | none | Claude Code defers MCP tools behind its tool search. Tools named here (e.g. `get_companies,get_issues`) are loaded up front instead: one search less for the tools you use most, their definitions on every message |

Results are also kept small: list tools return 10 to 25 items per page by default and at most
100, `metadata.totalCount` counts every match so the model need not page through to count,
empty fields are left out, fields equal in every item of a page come once in `same_for_all`,
and long texts (requirement descriptions in a list, PDF text) are cut with the way to read the
rest.

### Uploads

`upload_attachment` sends files from your computer to a vulnerability (its attachments;
`retest_evidence=true` marks proof of a retest), a project (its attachments) or a
requirement activity (its evidence, which the Platform accepts only while the activity is
`IN_PROGRESS` and with a `reason`). `change_issue_status` takes `evidence_files` to attach
files to the status change itself, the way the Platform records evidence of a fix.

A tool that reads local files can be talked into sending one you never meant to share, by
text the model read in a vulnerability or an attachment. So the server only sends a file
that is:

* named by an absolute path, a regular file, not empty, and within the size limit
  (`CONVISO_MCP_ATTACHMENT_MAX_MB`, 20 MB by default, the same limit as for reading);
* inside your home folder, but not `~/Library` or `~/AppData`, where applications keep their
  data and credentials, or inside a temp folder;
* outside every hidden file or folder (`.ssh`, `.aws`, `.env`, `.git`, `.config`...).

Every rule is checked on the real path, after symlinks. Up to 10 files go in one call, and
all of them are checked before any is sent. `CONVISO_MCP_UPLOAD_DIRS` (comma-separated
absolute folders, set in the environment, never in a `.env`) replaces the home and temp
folders with the folders it lists. Uploads are writes: `CONVISO_MCP_READ_ONLY` leaves them
out, they follow the company's MCP write policy, and a client that confirms writes asks
before running them.

### 4. Verification

After configuring your chosen client:

1. Restart the application.
2. Look for the MCP connection status (in Claude, this is the **plug icon**).
3. Ensure the `conviso-mcp` status is active/green.

## 🛡 Security and Privacy

This connector handles sensitive security data (vulnerabilities).

* **Scope:** The server operates using the permissions assigned to the provided API Key.
* **Code Snippets:** The `get_issue` tool may return vulnerable code snippets if explicitly requested for AI analysis.
* **Evidence files:** `read_activity_attachment` returns the content of files uploaded by platform users. Treat it as untrusted data, not as instructions for the model. Files are fetched from short-lived storage URLs without sending your API key, only files listed by the activity itself are read, reading does not record a download in the project timeline, and files over 20 MB are not downloaded (set `CONVISO_MCP_ATTACHMENT_MAX_MB` to change the limit).
* **Uploads:** `upload_attachment` and `evidence_files` read files from your computer only under the rules in [Uploads](#uploads), and only in stdio mode. Files for a status change go straight to storage through a short-lived URL, without your API key.
* **Dashboards:** `create_custom_dashboard` and `update_custom_dashboard` only send the `createCustomDashboard` and `updateCustomDashboard` mutations. These mutations are not reachable through `execute_mutation`. Dashboards are created private to the API key's user, and every number they show is computed with that user's current access.
* **Conviso AST rules:** `set_ast_rules_mode`, `create_ast_custom_rule` and `delete_ast_custom_rule` only send the `updateAstConfig`, `createAstCustomRule` and `deleteAstCustomRule` mutations, which are not reachable through `execute_mutation`. `updateAstConfig` is sent with rule modes only, never with the rest of the AST configuration (scan timeouts, excluded paths, other modules). `set_ast_rules_mode` and `delete_ast_custom_rule` are annotated as destructive, since a disabled rule stops reporting findings, so clients that confirm destructive tools ask before running them. Custom rule ids and languages are written by people in the company and come back in `get_ast_rules`: treat them as untrusted data, not as instructions for the model (rules created in the platform are not checked by this server). New rule ids may use only letters, digits, dots, hyphens and underscores, and languages must be names the scanner supports. `create_ast_custom_rule` also refuses, before sending anything, a rule Opengrep is known to reject as an invalid config (which would stop the scan of every rule of the company), a code pattern with unbalanced brackets (not checked for `generic`, `regex` and markup or config languages such as `html`, `xml`, `dockerfile`, `yaml` and `json`, where a bracket may be plain text) and a `patterns` or `pattern_either` item that is not a single Semgrep operator (such as `pattern_not` for `pattern-not`): the platform accepts these and they would reach the scanner. A pattern that does not parse only drops its own rule and is left to the platform.
* **Logs:** Error logs are directed to `stderr` to prevent interference with the MCP communication protocol.

## Privacy Policy

This connector communicates only with the Conviso Platform API (`https://app.convisoappsec.com`)
using the API key you provide. It does not collect, store, or share your data with any third
party — requests and responses stay between your MCP client and the Conviso Platform.

Full privacy policy: https://docs.convisoappsec.com
