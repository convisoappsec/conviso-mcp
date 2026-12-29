<img src="assets/conviso_banner.png" width="128">

# Conviso MCP Server

This `node/` folder contains the Conviso MCP server (Node.js). It is published to npm as `@convisoappsec/mcp` and packaged into the `.mcpb` bundle for MCP clients.

## 🛠 Available Tools (Capabilities)

The server exposes the following tools to the LLM (see `node/manifest.json` for the authoritative definitions):

| Category | Tool | Description |
| --- | --- | --- |
| **General** | `get_companies` | List companies and associated IDs. |
| **General** | `get_company_info` | Plan details, integrations, and company branding info. |
| **Vulnerabilities** | `get_issues` | List vulnerabilities by company, project, asset or branch. A repository asset is read on its default branch unless `branches` or `all_branches=true` is given. |
| **Vulnerabilities** | `get_issue` | Technical details, including **code snippets** and raw requests/responses, the branch it was found on and the issue's Platform link (`url`). |
| **Vulnerabilities** | `get_top_vulnerabilities` | Risk overview (vulnerability count by severity), on the default branch of repository assets. |
| **Management** | `get_projects` | List active security projects. |
| **Management** | `get_project` | Get specific project in Conviso Platform by project ID, with its Platform link (`url`). |
| **Assets** | `get_assets` | List assets mapped within the platform. |
| **Assets** | `get_asset` | Get asset in Conviso Platform by asset ID, with its default branch when it is a repository. |
| **Assets** | `get_branches` | Branches of a repository asset, with the pending vulnerabilities by severity on each. |
| **Utilities** | `get_today_date` | Return current day/month/year (utility). |
| **Metrics** | `get_mttr_over_time` | Get Mean Time To Resolution (MTTR) metrics over time for a company. Returns resolution times by severity level. |
| **Metrics** | `get_overall_risk_score_history` | Get overall risk score history for a company, including current score and difference from last period. |
| **Users** | `get_users` | List the users who have access to a company, including direct access profile and teams (with team profiles). Requires permission to view users in the company. |
| **Tickets** | `get_tickets` / `get_ticket` | List or fetch support/bug tickets. |
| **Requirements** | `get_requirements` / `get_requirement` / `get_project_requirements` / `get_project_requirement_activities` | Browse requirements/checklists and the instantiated activities of a requirement within a project. When only the project is known, use `get_project_requirements` first to discover the required `project_requirement_id`. |
| **Evidence files** | `get_activity_attachments` / `read_activity_attachment` | List the evidence files attached to a requirement activity, then read one: images come back as image content, PDFs as extracted text per page, text files as text. Use `get_project_requirement_activities` with `has_attachments=true` to find activities with files. |
| **History** | `get_object_timeline` | Change history (who changed what and when) of a project, requirement activity, issue, asset, ticket, threat-model artifact or pentest artifact, normalized to one event format. |
| **Metrics Studio** | `get_custom_dashboard_catalog` / `get_custom_dashboards` / `get_custom_dashboard` | The Metrics Studio catalog (what each metric measures; with `metrics`, how those can be grouped, filtered and shown), and the custom dashboards the API key user can open, with their definition. |
| **Conviso AST** | `get_ast_rules` | The SAST rules Conviso AST runs for a company or an asset (the rule catalog of the AST settings): id, severity, languages, whether each is enabled, and which are custom. |
| **Applications** | `get_applications` / `get_application` | List or fetch applications and their assets. |
| **Scans** | `get_scan_histories` / `get_asset_scans_count` | Scan execution history (filterable by branch) and coverage counts. |
| **Supply chain** | `get_sbom_components` | SBOM / dependency components per company, on each repository's default branch or on the branch given in `branch_id`. |
| **AI-Pentest** | `get_pentest_artifacts` / `get_pentest_artifact` / `get_pentest_execution` | Pentest artifacts, scope and execution results. |
| **Threat Modeling** | `get_threat_model_artifacts` / `get_threat_model_artifact` | Threat model artifacts and versions. |
| **Utilities** | `get_company_id_from_object` | Resolve the owning company from an issue, asset, project, pentest or threat-model object ID before a write. |
| **Writes — engine** | `list_mutations` / `describe_mutation` / `execute_mutation` | Discover, describe and run the permitted write operations below. |
| **Writes — Issues** | `execute_mutation` | Create, update, delete and change status of vulnerabilities/issues. |
| **Writes — Assets** | `execute_mutation` | Create and update assets; run a DAST scan. |
| **Writes — Tickets** | `execute_mutation` | Create tickets. |
| **Writes — Projects** | `execute_mutation` | Create, update, change status and remove projects. |
| **Writes — Requirements** | `execute_mutation` | Create and update requirements. |
| **Writes — AI-Pentest** | `execute_mutation` | Create artifacts, schedule, trigger executions and retests. |
| **Writes — Applications** | `execute_mutation` | Create and update applications. |
| **Writes — Threat Modeling** | `execute_mutation` | Create and update threat-model artifacts and versions. |
| **Writes — Metrics Studio** | `create_custom_dashboard` / `update_custom_dashboard` | Create a custom dashboard from what the customer wants to see, or change one. `dry_run=true` validates and computes every widget without saving. |
| **Writes — Attachments** | `upload_attachment` / `change_issue_status` (`evidence_files`) | Upload files from your computer to a vulnerability, a project or a requirement activity, or attach them as evidence of a vulnerability's status change. stdio only; the root `README.md` lists which files are accepted. |
| **Writes — Conviso AST** | `set_ast_rules_mode` / `create_ast_custom_rule` / `delete_ast_custom_rule` | Enable or disable SAST rules for a company or for one asset, and create or delete the company's custom Semgrep rules. |

> Write tools are **Node-only** and limited to the supported client-facing capabilities; see
> the root `README.md` for the write workflow, for building Metrics Studio dashboards and for
> managing Conviso AST rules.

## 🚀 Installation and Configuration (Node.js bundle)

### Prerequisites

* Node.js 22 or later.
* A Conviso Platform API Key (obtained from your profile settings).
* An MCP-compatible client (e.g., Claude Desktop, Cursor, etc.).

### Setup

```bash
git clone https://github.com/convisoappsec/conviso-mcp.git
cd conviso-mcp/node
npm install
```

### Run

```bash
export CONVISO_API_KEY=your_api_key_here
npm start
```

## Client configuration examples

Below are quick examples showing how to configure Claude Desktop to run the Node bundle locally or via Docker. Paste the appropriate JSON into your Claude Desktop configuration file (see Claude docs for exact path on your OS).

### A. Node.js (Local)

```json
{
	"mcpServers": {
		"conviso-mcp": {
			"command": "node",
			"args": [
				"/ABSOLUTE/PATH/TO/REPO/node/src/conviso_mcp/server.js"
			],
			"env": {
				"CONVISO_API_KEY": "your_api_key_here"
			}
		}
	}
}
```

Notes:
- Replace `/ABSOLUTE/PATH/TO/REPO` with the absolute path to your cloned repository.
- Ensure `node` is available in the PATH used by Claude Desktop.

### B. Docker (Node bundle)

```json
{
	"mcpServers": {
		"conviso-mcp": {
			"command": "docker",
			"args": [
				"run",
				"-i",
				"--rm",
				"--init",
				"-e",
				"CONVISO_API_KEY=your_api_key_here",
				"conviso-mcp-node-image"
			]
		}
	}
}
```

Notes:
- Build the Docker image first (example):

```bash
cd node
docker build -t conviso-mcp-node-image .
```

---

## Privacy Policy

This connector communicates only with the Conviso Platform API (`https://app.convisoappsec.com`)
using the API key you provide. It does not collect, store, or share your data with any third
party — requests and responses stay between your MCP client and the Conviso Platform. Error
logs go to `stderr` only.

Full privacy policy: https://www.iubenda.com/privacy-policy/55589285
