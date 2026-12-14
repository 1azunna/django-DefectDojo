# Pro feature map: DefectDojo Pro 3.5.101 against this fork

This maps every page and feature flag that the DefectDojo Pro demo (3.5.101, all flags turned on) shows to what branch `dev`
of this fork has, and plans the outstanding work. It was written from a read-only pass over `dev` at `19dbf1f9d`, and
its statuses, counts, IG references and next steps were corrected by a read-only audit of `dev` at `f482e54fc`
(2026-12-14; rows it changed say "Audit 2026-12-14"; see [Remaining work](#remaining-work-audit-2026-12-14)).
Every fork status below was checked against the code (routes, navigation, templates, models), not inferred from
keyword search. The Pro side comes from a capture of the demo taken on 2026-11-17 (see [Sources](#sources)).

Citation shorthand:

| Short form | Means |
|---|---|
| `nav:N` | `dojo/pro/shell/navigation.py:N` |
| `<app>/ui/urls.py:N` | `dojo/pro/<app>/ui/urls.py:N` |
| `PROG:N` | `dojo/pro/guide/PROGRESS.md:N` |
| `IG:N` | `dojo/pro/IMPLEMENTATION_GUIDE.md:N` (the owner-decisions table is IG:174-228) |
| `<spec>.md:N` | `dojo/pro/guide/<spec>.md:N`, the line of the feature's `##` heading |

Fork routes have no `/ui/` prefix. Pro serves `/ui/x`, and the fork serves the same page at `/x` (for example Pro
`/ui/asset/hierarchy` is the fork's `/asset/hierarchy`). Route differences beyond that prefix are noted in the rows.

Status values:

| Status | Meaning |
|---|---|
| **Built (matches Pro)** | Implemented, and neither PROGRESS nor the code records a deviation. Visual parity with the demo was not re-checked in this pass (see [Not verified](#6-not-verified)). |
| **Built with deviations** | Implemented, and the listed differences are recorded or visible in code, including deliberate owner decisions. |
| **Partial** | Part of the Pro feature exists in the fork, and the rest is missing. |
| **Locked/stub in fork** | The fork renders a LOCKED nav item, a disabled button or palette node, or a NotBuilt route. |
| **Missing** | Nothing in the fork implements it. |
| **OSS-equivalent** | The Pro page maps to an upstream OSS page that the fork already exposes in its Pro navigation. |
| **Not applicable** | Not something this fork can or should have. The row gives the reason. |

---

## 1. Feature map

Where Pro gates a page behind a flag, the flag sits in that page's row, so a flag is counted once. Rows for flags
that have no page of their own are in [1.8](#18-feature-flags-without-a-page-of-their-own).

### 1.1 Overview

| Pro area | Feature | Pro route | Pro flag | Fork status | Fork location | Spec / PROGRESS ref | Gap / note |
|---|---|---|---|---|---|---|---|
| Overview | Home (Command Center scene, posture, TV mode) | `/ui/` | — | Built with deviations | command_center `/` `pro_home` (command_center/ui/urls.py:6); nav `home` (nav:127) | first wave; PROG:138 | The Exec Brief and Ops Triage widgets are not built (analytics.md:350). "Review Claimed" stays unavailable on purpose (analytics.md, Deliberately not planned). |
| Overview | Dashboards 2.0 (layouts, sharing, kiosk, PDF, Schedule Exec Pack) | `/ui/dashboard-v2` | `dashboard_v2` | Built with deviations | dashboards `pro_dashboards` (dashboards/ui/urls.py:6); nav `dashboards` (nav:128) | PROG:7-8; analytics.md:672 | Export as PDF uses the browser print dialog (`templates/pro/dashboards/dashboard.html:38`). Schedule Exec Pack is still disabled (`dashboard.html:42`), although Report Schedules (2.5) now exist. Add to Report (analytics.md:318) and the Platform Health layout (:635) are missing. Pro turns off the classic dashboard when this flag is on, but the fork still shows it (see §1.9). |
| Overview | Executive Insights | `/ui/metrics/executive-insights` | — | Built (matches Pro) | insights `pro_insights_executive` (insights/ui/urls.py:6); nav `insights.executive` (nav:130) | first wave | — |
| Overview | Priority Insights | `/ui/metrics/priority-insights` | `next_generation_priority` | Built (matches Pro) | `pro_insights_priority` (insights/ui/urls.py:7); nav:131 | first wave | Uses the fork's own risk engine (prioritization). Pro's formula is proprietary (prioritization.md, Deliberately not planned). |
| Overview | Program Insights | `/ui/metrics/program-insights` | — | Built with deviations | `pro_insights_program` (insights/ui/urls.py:8); nav:132 | PROG:5 | The fork's Estimates settings sit in the nav under Settings › Configuration (nav:367). The Pro demo has no such nav item. |
| Overview | Remediation Insights | `/ui/metrics/remediation-insights` | — | Built (matches Pro) | `pro_insights_remediation` (insights/ui/urls.py:9); nav:133 | first wave | — |
| Overview | Tool Insights | `/ui/metrics/tool-insights` | — | Built (matches Pro) | `pro_insights_tool` (insights/ui/urls.py:10); nav:134 | first wave | — |
| Overview | My Work | `/ui/my-work` | `work_assignment` | Built (matches Pro) | `pro_my_work` (insights/ui/urls.py:14); nav `my_work` (nav:146) | first wave; PROG:150 (flaky query count) | — |
| Overview | Reporting › Generated Reports | `/ui/reporting/generated` | `reporting` | Built with deviations | reporting `pro_reporting_generated` (reporting/ui/urls.py:6); nav:148 | PROG:6, PROG:9; analytics.md:751, :779 | No retention setting (Pro calls `generated_reports/retention/`). There is no server-rendered PDF: IG:203 (WeasyPrint) has no answer yet, so this is an open owner question, not a decision. |
| Overview | Reporting › Report Schedules | `/ui/reporting/schedules/all` | `reporting` | Built with deviations | reporting `pro_reporting_schedules`, `pro_reporting_schedule_add`/`_edit`/`_runs` (reporting/ui/urls.py); nav `reporting.schedules`; beat `pro-reporting-schedule-tick` | analytics.md:705; IG:202 (Q23); PROGRESS "Report Schedules" | Pro's columns and cron cadence. Runs as the creator with their permissions at run time and emails the file to DefectDojo users (Q23), attached up to 5 MB, else linked. Pro makes schedules through the API only; the fork adds a form, a time zone, Run Now, Pause/Resume and a Runs page. Missing: the `report_schedules/` REST API and Schedule Exec Pack (`dashboard.html:42` stays disabled). |
| Overview | Reporting › Report Templates | `/ui/reporting/templates/all` | `reporting` | Built (matches Pro) | `pro_reporting_templates` (reporting/ui/urls.py:12); nav:149 | first wave | Pro also has a classic-migration status (`report_templates/classic-migration-status/`). That has no fork counterpart and needs none. |
| Overview | Reporting › Report Blocks | `/ui/reporting/blocks/all` | `reporting` | Built with deviations | `pro_reporting_blocks` (reporting/ui/urls.py:24); nav:150 | PROG:9; analytics.md:508 | Unclear whether all of Pro's block models are covered (analytics.md:508). |
| Overview | Reporting › Report Themes | `/ui/reporting/themes/all` | `reporting` | Built (matches Pro) | `pro_reporting_themes` (reporting/ui/urls.py:32); nav:151 | first wave | — |
| Overview | Calendar | `/ui/calendar` | `calendar` | OSS-equivalent | OSS `engagement_calendar`; nav `calendar` (nav:154), gated by `enable_calendar` | — | Pro's calendar is a Pro page (engagement/test type filters). The fork links the OSS calendar. |
| Overview | Calendar Feeds & Exports (iCal subscription) | `/ui/calendar-exports` | `calendar` | Built with deviations | reporting `pro_calendar_exports`, `pro_calendar_export_download`, `pro_calendar_feed_add`/`_rotate`/`_revoke`, feed `pro_calendar_feed` (`/calendar/feed.ics`, the one `Pro:` LOGIN_EXEMPT_URLS line) (reporting/ui/urls.py); nav `calendar_feeds` | Q12; PROGRESS "Calendar Feeds & Exports" | Pro's page is only the Export as ICS download (`/api/vue/calendar/export/`, session auth); the fork has that export plus the per-user hashed, rotatable, revocable iCal feed of Q12, which Pro does not have. All-day engagements with an exclusive end, UTC tests, stable UIDs. Feed tokens appear in the nginx and uWSGI access logs (the token is in the query string); operators can mask it with an nginx `map` in `log_format`, or set `access_log off` on a `/calendar/feed.ics` location (PROGRESS has both). The fork leaves nginx config unchanged. |

### 1.2 Sensei + AI

| Pro area | Feature | Pro route | Pro flag | Fork status | Fork location | Spec / PROGRESS ref | Gap / note |
|---|---|---|---|---|---|---|---|
| Sensei + AI | Sensei hub (capability cards, repositories, fix status) | `/ui/ai/sensei` | — | Built with deviations | sensei `pro_sensei` (sensei/ui/urls.py:10); nav `sensei` (nav:161) | ai-sensei.md:308, :462; PROG:41-42 | Hosted scanning, Cloud Account and AI Agent are shown as not available (`templates/pro/sensei/hub.html:12-13`, `:33`; `_activity.html:2`). The human approval gate replaces auto-remediation (ai-sensei.md, Deliberately not planned). |
| Sensei + AI | Sensei Connections (GitHub App, cloud, agent targets) | `/ui/ai/sensei/connections` | — | Built with deviations | GitHub App setup `pro_sensei_github_app_setup` at `ai/sensei/setup` (sensei/ui/urls.py:15-27) | PROG:50 | The route differs. Only GitHub App connections exist; the cloud and agent connection cards are not available. |
| Sensei + AI | AI Model Settings | `/ui/ai/sensei/model-settings` | — | Built with deviations | `pro_ai_model_settings` at `ai/model-settings` (sensei/ui/urls.py:6); nav (nav:174), superuser | ai-sensei.md:35; PROG:39 | The route differs. Only the Anthropic SDK is supported; OpenAI and Gemini are deliberately left out. The demo shows this item LOCKED for its admin, while the fork shows it to superusers. |
| Sensei + AI | Ask Sensei and Assistant Gallery | `/ui/sensei/ask`, `/ui/sensei/ask/gallery` | `assistant` | Not applicable | — | — | Both return Pro's 404 page on 3.5.101 and are not in the Pro nav. Pro has retired them. |
| Sensei + AI | Threat Modeling (list and New Threat Model wizard) | `/ui/threat-modeling`, `/ui/threat-modeling/new` | `threat_modeling` | Built with deviations | `pro_threat_modeling`, `pro_threat_model_new` (sensei/ui/urls.py:38-39); nav (nav:164), admin | ai-sensei.md:1007; PROG:45 | There is no flag. Access uses Product_Edit. The quota endpoint (`threat_models/quota/`) has no counterpart. |
| Sensei + AI | Advisor | `/ui/advisor` | `ai_recommendations` | Built with deviations | `pro_advisor` (sensei/ui/urls.py:33); nav (nav:166) | ai-sensei.md:859; PROG:44 | It parses model output differently from the spec (PROG:44). |
| Sensei + AI | Advisor › Hierarchy Suggestions | `/ui/advisor/hierarchy` | `advisor_hierarchy` | Built with deviations | hierarchy `pro_advisor_hierarchy` (hierarchy/ui/urls.py:54); nav (nav:168) | remediation-explorer.md:370; PROG:55 | P8 8.4 built 8 of the 13 NotBuilt routes (name checks, h9 pairs, label, precision, shadow); placement, discovery, prevention, organize and telemetry still answer 404 with the reason. Pro's demo now has this page on (seen 2026-11-29). The fork shows this as its own nav leaf; Pro reaches it from Advisor. |
| Sensei + AI | Advisor › Tier Advisor | `/ui/advisor/tier` | `tier_advisor` | Locked/stub in fork | disabled "Tier Advisor" button (`templates/pro/sensei/advisor.html:10`) | ai-sensei.md, Deliberately not planned ("Hierarchy and Tier Advisor") | Pro calls `recommendations/capacity/` and `/projection/`. Q11. |
| Sensei + AI | MCP Service page and MCP server | `/ui/ai/mcp-service`; server `/api/v2/mcp/` | `mcp` | Built with deviations | connectors `pro_mcp_service`, `/mcp`, `/api/v2/mcp/` (connectors/ui/urls.py:55-62); mcp_oauth clients (mcp_oauth/ui/urls.py:12-16); nav `mcp` (nav:172) | ai-sensei.md:220, :713; PROG:40, PROG:46 | There are 11 read-only tools over organizations, assets, findings, SLA, scanners, remediation and root causes (`dojo/pro/connectors/mcp.py:471-546`). Pro's core Engagement and Test tools are absent (core tools now `mcp.py:490-560`). The Asset Hierarchy, Reporting and Dashboards toolsets, with write tools behind `mcp:write`, are built (P7 7.1, rows below). There are no MCP sessions or SSE (not planned). IG:225 is answered: approved 2026-11-18 as built (audit 2026-12-14). |
| Sensei + AI | MCP: Asset Hierarchy toolset | (server toolset) | `mcp_asset_hierarchy` | Built with deviations (P7 7.1) | `toolset="hierarchy"` tools in `dojo/pro/connectors/mcp_toolsets.py:405-450`, incl. the write tool `_set_asset_parent` | ai-sensei.md "MCP toolsets"; P7 7.1 | Superuser switch per toolset, off by default; writes need `mcp:write`. Asset creation and suggestion apply not built. (Audit 2026-12-14: was Missing.) |
| Sensei + AI | MCP: Reporting toolset | (server toolset) | `mcp_reporting` | Built with deviations (P7 7.1) | `toolset="reporting"` tools in `mcp_toolsets.py:456-481`, incl. the write tool `_generate_report` | ai-sensei.md "MCP toolsets"; P7 7.1 | No report template or schedule writes. (Audit 2026-12-14: was Missing.) |
| Sensei + AI | MCP: Dashboards 2.0 toolset | (server toolset) | `mcp_dashboards` | Built with deviations (P7 7.1) | `toolset="dashboards"` tools in `mcp_toolsets.py:487-511` (create, copy and rename writes) | ai-sensei.md "MCP toolsets"; P7 7.1 | No widget edits. (Audit 2026-12-14: was Missing.) |
| Sensei + AI | MCP: PSIRT toolset | (server toolset) | `mcp_psirt` | Not applicable | — | — | It needs PSIRT, which is a separately licensed Pro module and is LOCKED in the fork (see §1.5). |

### 1.3 Agent Shield (new sidebar section)

| Pro area | Feature | Pro route | Pro flag | Fork status | Fork location | Spec / PROGRESS ref | Gap / note |
|---|---|---|---|---|---|---|---|
| Agent Shield | Agent Shield overview (hooked agents, intercepted prompts, blocked calls) | `/ui/agent-shield` | `agent_shield` | Built with deviations | ai_guardrails `pro_agent_shield` at `agent-shield` (ai_guardrails/ui/agent_shield.py, agent_shield.py); nav `agent_shield.overview` in the AGENT SHIELD section | ai-sensei.md "Agent Shield section, Overview and Agent Targets (P7 7.3, 7.5)"; PROGRESS "Agent Shield section, Overview and Agent Targets" | Q2. Over 7 days from the Prompt Activity ledger, superusers only: Agents Covered, Users Seen, Events Matched, Calls Blocked, Warnings; the viewer's own AI Packages and AI Provider Keys. Guardrail Collectors, Scanned Hosts and the Posture and Test pillars are shown Not Available (no collectors, no laptop scans, no red teaming); Govern counts the viewer's unauthorized AI packages since 7.4. |
| Agent Shield | AI Inventory (AI-BOM: assistants, MCP servers, models, packages, skills, keys) | `/ui/location/ai-inventory` | `ai_inventory` | Partial | attack_surface `pro_ai_inventory` (attack_surface/ui/urls.py:32); nav `agent_shield.ai_inventory` (moved into AGENT SHIELD by 7.3; old key aliased) | PROG:60 | Only the AI Package kind is filled, from finding components matched against a package catalog (`dojo/pro/attack_surface/ai.py:1-11`). The other kinds are shown as unavailable (`ai_inventory.html:27`). There is no AI-BOM export; the Authorization column shows the AI Governance Policies' verdicts since 7.4. It sits in the AGENT SHIELD section, as Pro places it with `agent_shield` on (7.3). |
| Agent Shield | Agent Targets | `/ui/agent-shield/agent-targets` | `agent_shield` | Built with deviations | ai_guardrails `pro_agent_targets` at `agent-shield/agent-targets`; nav `agent_shield.agent_targets`; the Sensei hub "AI Agents" card links it | ai-sensei.md "Agent Shield section, Overview and Agent Targets (P7 7.3, 7.5)" | Q28: the empty state only (no data source; no target is invented or can be added). Pro redirects to the Sensei hub's AI Agents capability. |
| Agent Shield | Prompt Activity (hook decisions ledger) | `/ui/ai-guardrails/activity` | `ai_inventory` | Built with deviations | ai_guardrails `pro_ai_guardrails_activity` at `ai-guardrails/activity`, fed by `pro_ai_guardrails_claude_code_hook` at `api/v2/ai_guardrails/claude_code/hook/` (ai_guardrails/ui/urls.py); nav `agent_shield.prompt_activity` (moved by 7.3; old key aliased), superuser | ai-sensei.md "AI Guardrails and Prompt Activity (P7 7.2)"; PROGRESS "AI Guardrails and Prompt Activity" | Q1: only matched events are stored, as a keyed hash, the policy, the decision and an excerpt of at most 500 characters redacted before the cut; purged after 30 days. Filters Decision, Event, User and Policy and per-decision counts. Not built: Pro's daily chart, Agent, Host and Collector columns, and Allowed (unmatched) events. Sits in the AGENT SHIELD section since 7.3 (`agent_shield.prompt_activity`, nav:260). |
| Agent Shield | AI Guardrails (policies, collectors) | `/ui/settings/ai-guardrails` | `ai_inventory` | Built with deviations | ai_guardrails `pro_ai_guardrails` (tabs Policies, Setup, Settings), `pro_ai_guardrails_policy_add`/`_edit`/`_delete` (ai_guardrails/ui/urls.py); nav `agent_shield.ai_guardrails` (moved by 7.3; old key aliased; still in the settings hub under "Elsewhere in the app"), superuser | ai-sensei.md "AI Guardrails and Prompt Activity (P7 7.2)"; PROGRESS "AI Guardrails and Prompt Activity" | Q1, Q18. A flat list of policies (Pro's rules) with custom pattern, built-in secret detectors and command blocklist; Block, Warn (Claude Code `systemMessage`), Log; per-user scope. Not built: Pro's policy container with Monitor/Enforce mode, Collectors and their tokens (the hook uses the developer's own API token, Q1), the Redact and Ask actions, Tool or MCP server, File path and Package install rules, agents other than Claude Code, group scope, Starter Policy and editable retention (fixed at 30 days, Q1). |
| Agent Shield | AI Governance Policies | `/ui/settings/ai-governance-policies` | `ai_inventory` | Built with deviations | attack_surface `pro_ai_governance_policies` at `settings/ai-governance-policies` with `_policy_add`/`_edit`/`_delete`, `pro_ai_governance_evaluate`, `pro_ai_governance_settings` (attack_surface/ui/urls.py, ui/governance.py, governance.py); nav `agent_shield.governance_policies` (replaced the 7.3 placeholder; settings hub under Elsewhere), Locations on | ai-sensei.md "AI Governance Policies (P7 7.4)"; PROGRESS "AI Governance Policies" | Q2, Q18. AI packages only (the other six kinds shown unavailable), matched by Pro's four match types over `pkg:generic/<name>[@<version>]`; scope global / organization / asset, the most specific scope wins (then match, then decision, then id); Authorized, Unauthorized, Needs Review; unauthorized packages (and, with Pro's switch, needs review ones) become findings through the OSS importer path (one AI Governance test per asset, reimport closes); verdicts feed AI Inventory and the Overview's Govern pillar. Not built: owner, Starter policies, per-asset Re-evaluate, a policy API, other kinds and ecosystems. |

### 1.4 Connect

| Pro area | Feature | Pro route | Pro flag | Fork status | Fork location | Spec / PROGRESS ref | Gap / note |
|---|---|---|---|---|---|---|---|
| Connect | Upstream Connectors | `/ui/connections/upstream` | — | Built with deviations | connectors `pro_connectors_upstream` (connectors/ui/urls.py:7-23); nav `upstream` (nav:182) | connectors-import.md:96-1535; PROG:16-31, PROG:51 | 131 of the 145 Pro catalog entries render as not available (14 `ConnectorSpec` keys in `dojo/pro/connectors/registry.py`, `catalog()` at `:1215`; the five rebuilt connectors replaced the retired OSS-API ones, Vulners is gone). Four connectors were never run against a live API (PROG:28-31). The Ingestion Health button and tile message are built (see §1.7). |
| Connect | Downstream Connectors (ticketing, incident, messaging catalog) | `/ui/connections/downstream` | — | Built with deviations | `pro_connectors_downstream` (connectors/ui/urls.py:24-52); catalog `dojo/pro/connectors/downstream.py:55-80` | connectors-import.md:1860; PROG:49 | GitHub (ticketing) and Amazon SNS (messaging, P9 9.4) are Pro integrators. The Jira, Slack, Teams, Email and Webhook tiles show OSS configuration (`downstream.py:1-9`); the Jira tile's Manage Configuration opens Ticket Routing (`/connections/downstream/jira/all`, read-only, P9 9.5), and the tile shows summary counts (Issue Tracker Mappings, Errors) linking there instead of an inline mapping list (owner decision 2026-12-08). The other 13 services are not available (Opsgenie and PagerDuty included, owner answer Q14). Pro's legacy Jira migration plan has no counterpart. |
| Connect | Authorization › Providers (SSO) | `/ui/connections/authorization` | — | Built with deviations | governance `pro_authorization_providers` (governance/ui/urls.py:15-17); identity OIDC/OAuth (identity/ui/urls.py:20-23); nav (nav:189) | identity.md:447, :595, :759, :797; PROG:47 | OIDC, 7 OAuth 2.0 providers, SAML 2.0 (P4 4.6 part 1, `settings/saml`, needs the image rebuilt with djangosaml2/pysaml2; PROGRESS "SAML 2.0 sign-in provider") and LDAP, BETA (P4 4.6 part 2, `settings/ldap`, sign-in through the password form, needs the image rebuilt with python-ldap; PROGRESS "LDAP sign-in provider, BETA") are built. SCIM 2.0 provisioning, BETA (P4 4.6 part 3, `settings/scim`, hand-built `scim/v2/` Users endpoints; PROGRESS "SCIM 2.0 provisioning, BETA") is built. RBAC R4 (RBAC mode only; PROGRESS "RBAC identity integrations, R4"): SCIM Groups for the groups SCIM created, and a Group Mapping card on the OIDC, OAuth, SAML and LDAP pages (sync on sign-in, superuser-approved, never Owner, removes only what it created). |
| Connect | Authorization › Login Settings | `/ui/settings/login` | — | Built with deviations | `pro_login_settings` (governance/ui/urls.py:13); nav (nav:192) | identity.md:243; PROG:38 | It uses the request-scoped cache. Break-glass login is for superusers only (IG:219). |
| Connect | Authorization › MFA Settings and administrator MFA reset | `/ui/settings/mfa` | `admin_mfa_reset` | Built with deviations | identity `pro_mfa_settings`, `pro_mfa_reset`, `pro_mfa_reset_api` (identity/ui/urls.py:6-17); nav (nav:194) | identity.md:96; PROG:37 | The set-up steps render as pages, not dialogs. |
| Connect | Diagnostics | `/ui/diagnostics/all` | — | Built with deviations | diagnostics `pro_diagnostics` (diagnostics/ui/urls.py:6); nav (nav:199) | prioritization.md:569 | Failed OSS imports are not recorded: the post-import hook (`dojo/pro/diagnostics/signals.py:10-31`) records completed imports only. Whether connector-sync failures cover the gap is not verified (audit 2026-12-14). |
| Connect | Import › Add Findings | `/ui/import` | — | Built with deviations | `pro_add_findings` (connectors/ui/urls.py:53-54); nav (nav:201) | connectors-import.md:2279 | Asynchronous Add Findings is missing (decision IG:192). |
| Connect | Import › Smart Upload and Unassigned Findings | `/ui/smart-upload/import`, `/ui/smart-upload/findings` | `smart_upload` | Built with deviations (P9 9.1) | `pro_smart_upload`, `pro_unassigned_findings` (+ `_assign`, `_disregard`), `dojo/pro/ingest/smart_upload.py`, `dojo/pro/ingest/tasks.py`, migration `pro_ingest.0002_smart_upload`, nav `import.smart_upload`, `import.unassigned` | connectors-import.md "Smart Upload and Unassigned Findings"; IG:190 (retention decided 2026-11-29; endpoints-as-rules declined 2026-12-02) | No API, saved views or Columns picker; Host column in place of Endpoints. |
| Connect | Import › Universal Importer (External Tools) | `/ui/external-tools` | — | Built with deviations (P9 9.3) | `external-tools` (`pro_external_tools`), `dojo/pro/connectors/external_tools.py`, `pro/connectors/external_tools.html`, nav `import.external_tools` | connectors-import.md "External Tools page"; IG:193 (decided 2026-11-29) | Lists only DefectDojo-maintained, openly available tools (REST API import/export, GitHub Action, MCP Server), never Pro's binaries. The rail item is labelled "External Tools", not "Universal Importer"; the OSS account menu links to the page through one `Pro:` line (owner decision 2026-12-02). |
| Connect | Import › Universal Parser (list and 3-step wizard) | `/ui/universal-parser/all`, `/new` | `universal_parser` | Built with deviations (P9 9.2 part 1) | ingest `pro_universal_parsers`, `pro_universal_parser_new`, `_inspect`, `_preview`, `pro_universal_parser`, `_impact`, `_toggle`, `_import` (ingest/ui/urls.py:6-13); nav `import.universal_parser`, not locked (nav:317); Pro API `/api/v2/pro_universal_parsers/` | connectors-import.md "Universal Parser"; IG:188 (decided 2026-11-29) | Not on the OSS import pages or `/api/v2/import-scan/` (IG:188). Part 2 not built: Add Findings integration, Columns/density/saved views, tree select, Markdown preview, revisions endpoint and diff. (Audit 2026-12-14: was Locked/stub.) |

### 1.5 Act

| Pro area | Feature | Pro route | Pro flag | Fork status | Fork location | Spec / PROGRESS ref | Gap / note |
|---|---|---|---|---|---|---|---|
| Act | Triage Engine › Rules (builder, versions, templates) | `/ui/rules-engine-v2/all` | `rules_engine_v2` | Built with deviations | rules `pro_rules` (rules/ui/urls.py:6-24); nav (nav:228-231) | rules-engine.md:45-453; PROG:13-15, PROG:24 | 3 palette nodes are greyed out as "Not available in this build" (`nodes.UNAVAILABLE_CATALOGUE`: On Asset Event, Add Asset Tags, Set SLA Configuration); Publish to an SNS Topic is built (P9 9.4); On an Inbound Webhook, Find Findings by a Value, On a Missing Scan, When a Group of Scans Has Landed and Generate a Report are built (P3 3.9, PROGRESS rows). The visual canvas is unclear against Pro (rules-engine.md:371). Accept Risk into an existing acceptance (:218) and Preview with planned tags (:269) are missing; engine item kinds (:528) are built for webhook, asset and scan items only as far as those triggers need (no asset fields vocabulary in the builder). There is no Rules REST API (:959). |
| Act | Triage Engine › Runs | `/ui/rules-engine-v2/runs` | `rules_engine_v2` | Built (matches Pro) | `pro_rule_runs` (rules/ui/urls.py:8); nav:232 | first wave | — |
| Act | Triage Engine › Deliveries | `/ui/rules-engine-v2/deliveries` | `rules_engine_v2` | Built (matches Pro) | `pro_rule_deliveries` (rules/ui/urls.py:9); nav:234 | PROG:13 | — |
| Act | Triage Engine › Webhook Receivers and the Inbound Webhooks gateway | `/ui/rules-engine-v2/webhook-receivers` | `inbound_webhooks` (OFF on the demo) | Built with deviations | `pro_webhook_receivers` and the public `pro_webhook_receive` (rules/ui/urls.py); `dojo/pro/rules/webhooks.py`; nodes `trigger.webhook`, `lookup.finding`; nav `triage.webhook_receivers` | rules-engine.md:620; IG:206 (approved, Q24); PROGRESS "Webhook Receivers, On an Inbound Webhook, Find Findings by a Value" | Off until a superuser turns receivers on (Triage Engine Settings, Q24/Q18). Every refusal of a known receiver answers the same 404; the token is shown once; no Webhook Gateway, no Jira receiver card, no Vendor Scheme, no REST API (deviations listed in PROGRESS). |
| Act | Triage Engine › Classic Rules | `/ui/rules-engine/all` | `rules_engine` | Not applicable | — | rules-engine.md, Deliberately not planned | This is Pro's legacy v1 engine, which Pro converts to v2. The fork never had a classic engine, so there is nothing to convert. |
| Act | Vulnerability Explorer | `/ui/vulnerability-explorer` | — | Built with deviations | explorer `pro_vulnerability_explorer` (explorer/ui/urls.py:8-12); nav (nav:239) | remediation-explorer.md:602 | "Sync KEV/EPSS Data" is present (`vulnerability_list.html:19`). Link as Alias / Unlink is missing (:602). Source Ratings shows Pro's empty state. |
| Act | Root Causes | `/ui/root-cause/all/` | `finding_correlation` | Built with deviations | `pro_root_causes` (explorer/ui/urls.py:22-27); nav (nav:241) | remediation-explorer.md:662 | The Domain and Sensei columns are not feasible. It is unclear whether the list runs in SQL (:662). |
| Act | Remediation Center › Overview | `/ui/remediation-center/` | `remediation_center` | Built with deviations | remediation `pro_remediation_overview` (remediation/ui/urls.py:6); nav (nav:243) | remediation-explorer.md:692; PROG:11-12 | The My Teams / Work by Team view renders, but actions have no owning team (`remediation/ui/views.py:148-155`; IG:217 still has no answer). |
| Act | Remediation Center › Action Queue | `/ui/remediation-center/actions/` | `remediation_center` | Built with deviations | `pro_remediation_actions` (remediation/ui/urls.py:9-15); nav (nav:244) | remediation-explorer.md:45, :299 | Create Ticket through Jira is missing (:299). |
| Act | Remediation Center › Campaigns | `/ui/remediation-center/campaigns/` | `remediation_center` | Built (matches Pro) | `pro_remediation_campaigns` (remediation/ui/urls.py:16-17); nav (nav:246) | first wave | — |
| Act | Risk Acceptances | `/ui/risk-acceptance/all` | — | Built with deviations | explorer `pro_risk_acceptances` (explorer/ui/urls.py:36); nav (nav:250) | platform-settings.md:226; PROG:34 | There is no Assignees column. New Risk Acceptance and the Decision / Security Recommendation columns belong to Risk Acceptances 2.0 (§1.8). |
| Act | Targeted Risk Analyses (PCI DSS 12.3.1) | `/ui/regulatory/targeted-risk-analyses` | none at route level (`pci_dss` per the spec) | Built with deviations | compliance `pro_targeted_risk_analyses` `regulatory/targeted-risk-analyses` (+ `new`, `<id>`, `<id>/edit`, `<id>/approve`, `<id>/delete`; compliance/ui/urls.py); nav `targeted_risk_analyses` in ACT after Risk Acceptances | platform-settings.md "PCI DSS: scope, Targeted Risk Analyses, PCI Scan Evidence"; PROG "PCI DSS scope, Targeted Risk Analyses, PCI Scan Evidence" | Q18: shown while the superuser PCI DSS setting is on. Instance-wide records with Pro's fields plus owner, approval and a server-side 12-month review status; written and approved by superusers and global Product_Edit holders. No REST API. |
| Act | PCI Scan Evidence (Req. 11, quarterly) and PCI DSS scope | `/ui/pci/scan-evidence` | `pci_dss` | Built with deviations | compliance `pro_pci_scan_evidence` `pci/scan-evidence`, `pro_pci_scan_evidence_workbook` `pci/scan-evidence/workbook`, `pro_pci_asv_scan_add` `pci/scan-evidence/<product_id>/asv-scans/new`, `pro_pci_asv_scan_edit|delete` `pci/asv-scans/<id>/...`, `pro_regulatory_profile_confirm_scope`; nav `pci_scan_evidence` in ACT | platform-settings.md "PCI DSS: scope, Targeted Risk Analyses, PCI Scan Evidence"; PROG "PCI DSS scope, Targeted Risk Analyses, PCI Scan Evidence" | Q18: superuser PCI DSS setting, not a flag. Scope fields and Confirm Scope on the Regulatory Profile; quarterly checks for 11.3.1 (imports, high/critical open at quarter end, scan after fix), 11.3.2 (ASV scans people record) and 6.3.3 (one month from first found); Critical Patch Clock; xlsx workbook. Not built: 11.3.1.2, significant-change and 11.4 checks, the scope inventory export, ASV report uploads. In-scope assets only. |
| Act | CRA Article 14 Reports | `/ui/regulatory/reports` | `remediation_center` (router meta) | Built with deviations | compliance `pro_cra_reports` `regulatory/reports`, `pro_cra_report` `regulatory/reports/<id>` (+ `new`, `edit`, `mark/<stage>`, `delete`, `suggestions/<finding>/start|dismiss`; compliance/ui/urls.py); nav `cra_reports` in ACT after Risk Acceptances; beat `pro-cra-deadline-alerts-hourly` | platform-settings.md "Compliance records"; PROG "CRA Article 14 Reports" | Q18: gated on the Regulatory Profiles setting (6.1), not a flag: off => nav hidden, every page 404, no alerts. Deadlines from Regulation (EU) 2024/2847 Art. 14. Hourly alerts instead of the spec's daily run. Linked findings are many-to-many (spec: one `finding` FK). No REST API (the spec names none). See §3 for Pro's own gate. |
| Act | PSIRT (10 pages: Import SBOM, Advisory Feeds, Components, Feed Rules, Matching Rules, Feed Findings, Cases, Advisories, SLA Policies, PSIRT Settings) | `/ui/psirt/*` | `psirt` (+ `psirt_engine` licence) | Locked/stub in fork | nav `psirt` group and 10 leaves locked (nav:209-225, :252) | platform-settings.md, Deliberately not planned | Locked on the demo too. Every PSIRT API returns `not_licensed`. Q15. |

### 1.6 Explore

| Pro area | Feature | Pro route | Pro flag | Fork status | Fork location | Spec / PROGRESS ref | Gap / note |
|---|---|---|---|---|---|---|---|
| Explore | Attack Surface › Locations | `/ui/location/all` | `locations` | Built with deviations | attack_surface `pro_locations` (attack_surface/ui/urls.py:8-14); nav (nav:263) | remediation-explorer.md:194; PROG:57 | There are no default saved views. Edit and Delete open pages, not dialogs. The STATUS and RELATIONSHIP columns are blank. Kebab menus and Export are omitted. |
| Explore | Attack Surface › URLs | `/ui/url/all` | `locations` | Built with deviations | `pro_urls`, `pro_url_new`, `pro_url_edit` (attack_surface/ui/urls.py:15-17); nav (nav:265) | PROG:57 | Same deviations as Locations. |
| Explore | Attack Surface › Dependencies (incl. supplier and support metadata) | `/ui/dependency/all` | `locations` | Built with deviations | `pro_dependencies` … `pro_dependency_support` (attack_surface/ui/urls.py:18-22); nav (nav:267) | remediation-explorer.md:476; PROG:58 | Records are kept per Organization, where Pro keeps them per pURL; the owner confirmed this on 2026-11-18 (Q19, Owner answers 2026-11-18). |
| Explore | Attack Surface › Source Code | `/ui/location/code` | `locations` | Built (matches Pro) | `pro_code_locations` (attack_surface/ui/urls.py:9); nav (nav:270) | PROG:58 | — |
| Explore | Attack Surface › Cloud Resources | `/ui/location/cloud` | `locations`, filled by `connector_locations` | Built with deviations | `pro_cloud_resources` (attack_surface/ui/urls.py); nav `attack_surface.cloud_resources` | PROG:60; PROG "Connector Location Inventory" | Rows are Google Cloud projects (from the Google connector records) and, since P8 8.5, the cloud resources the Wiz connector reports (`pro_connectors.ConnectorLocation`), scoped to the viewer's assets; resource rows show finding counts as unavailable. GitHub and GitLab feed nothing (Pro records no locations for repositories). |
| Explore | Attack Surface › Images | `/ui/location/images` | `container_images` | Built with deviations | `pro_container_images` (attack_surface/ui/urls.py:24-30); nav `attack_surface.container_images` labelled "Container Images" (nav:274) | PROG:59 | The nav label is "Images", as in Pro (P1 1.4; nav:433). Records are kept per Organization (Q19). Images are captured only from Trivy, Grype and Anchore imports. |
| Explore | Attack Surface › Domains | `/ui/location/domains` | `asset_discovery` | Built with deviations | `pro_domains` (attack_surface/ui/urls.py:33); nav (nav:279) | PROG:60 | Derived from the hosts of visible URLs. There is no New Location. |
| Explore | Attack Surface › IP Addresses | `/ui/location/ips` | `asset_discovery` | Built with deviations | `pro_ip_addresses` (attack_surface/ui/urls.py:34); nav (nav:281) | PROG:60 | Same as Domains. |
| Explore | Attack Surface › Certificates | `/ui/location/certificates` | `asset_discovery` | Built with deviations | `pro_certificates` (attack_surface/ui/urls.py:35); nav (nav:283) | PROG:60 | Empty until something writes the Certificate side table. There is no New Location. |
| Explore | Attack Surface › Asset Discovery (unmanaged devices seen by EDR) | `/ui/device/unmanaged` | `device_discovery` | Built with deviations | attack_surface `pro_unmanaged_devices` `device/unmanaged`; nav `attack_surface.asset_discovery` (superusers and staff, Locations on) | remediation-explorer.md 'Asset Discovery: unmanaged devices (P8 8.6)'; PROG "Asset Discovery: unmanaged devices" | Q10: Pro's columns and empty state; no EDR connector, so no devices, tiles, Show Dismissed or filters. Q18: no flag; gated by `locations_enabled()` and the connector view permission (Pro's ConnectorView). |
| Explore | Attack Surface › Components | `/ui/component/all` | — | Built (matches Pro) | `pro_components` (attack_surface/ui/urls.py:23); nav (nav:285) | PROG:57 | — |
| Explore | Organizations | `/ui/organization/all` | `v3_relabel` (labels) | OSS-equivalent | OSS `product_type`; nav (nav:289) | — | Pro's list and grid views and saved table views are not in the OSS page. |
| Explore | Assets › Hierarchy | `/ui/asset/hierarchy` | `asset_hierarchy_v2` (menu); internal `assetHierarchy` | Built with deviations | hierarchy `pro_asset_hierarchy` (hierarchy/ui/urls.py:12-17); nav (nav:291) | remediation-explorer.md:370; PROG:52-55 | The Organization row is locked and traversal stops at hidden assets. There is no Asset_Hierarchy_Edit permission. The 400 error body differs. |
| Explore | Assets › Change Plans | `/ui/asset/hierarchy/plans` | internal `changePlans` | Built with deviations | `pro_hierarchy_plans` (hierarchy/ui/urls.py:18-19); nav (nav:293) | remediation-explorer.md:531; PROG:54 | Apply is all or nothing; Pro applies batch by batch. |
| Explore | Assets › All | `/ui/asset/all` | — | OSS-equivalent | OSS `product`; nav (nav:295) | — | Pro adds hierarchy columns, a suggestions banner and Bulk Edit. |
| Explore | Assets › Needs Attention | `/ui/asset/needs-attention` | internal `assetOnboardingInbox` | Built (matches Pro) | explorer `pro_assets_needs_attention` (explorer/ui/urls.py:16-18); nav (nav:296) | remediation-explorer.md:828 | Includes the Unplaced reason (`explorer/constants.py:51`). |
| Explore | Engagements › Active, All | `/ui/engagement/active`, `/ui/engagement/all` | — | OSS-equivalent | OSS `active_engagements`, `all_engagements`; nav (nav:299-300) | — | — |
| Explore | Tests | `/ui/test/all` | — | Built with deviations | explorer `pro_tests` (explorer/ui/urls.py:31-32); nav (nav:304) | platform-settings.md:153; PROG:33 | Helper and annotation names differ from the spec. |
| Explore | Findings › Active, Mitigated, All, Groups, Risk Accepted, Templates | `/ui/finding/*`, `/ui/finding-group/all`, `/ui/finding-template/all` | — | OSS-equivalent | OSS `open_findings`, `closed_findings`, `all_findings`, `open_finding_groups`, `accepted_findings`, `templates`; nav (nav:306-312) | — | Pro's lists add the Triage button (Keyboard Triage, built: P3 3.3), bulk Archive (built: P3 3.7, through the existing Pro bulk-action include) and Merge, and custom-field columns. |
| Explore | Surveys › Surveys, Questions | `/ui/survey/all`, `/ui/question/all` | — | OSS-equivalent | OSS `questionnaire`, `questions`; nav (nav:314-317) | — | — |
| Explore | Archived (soft-removed records) | `/ui/archived` | `hierarchy_archive` | Built with deviations | hierarchy `pro_archived` (`/archived`, hierarchy/ui/urls.py), `pro_archive` / `pro_archive_findings` (the Archive page), `/api/v2/archive/records/` and `{model}/{id}/archive_preview/` / `archive/`; services `dojo/pro/hierarchy/archive.py`, hiding helper `dojo/pro/archived.py`; nav EXPLORE › Archived | PROGRESS "Archive" | Q8. Archives Organizations, Assets, Engagements, Tests (with everything under them) and selected Findings, one `archive_batch` per action; Pro pages hide archived rows, OSS lists show them. Edit permission on every row (Pro: delete). No retention period or purge (Deleted On shows Never), no feature flag (Q18), no tree browsing of an archive's contents, no Triage Engine archive action. |

### 1.7 Settings

| Pro area | Feature | Pro route | Pro flag | Fork status | Fork location | Spec / PROGRESS ref | Gap / note |
|---|---|---|---|---|---|---|---|
| Settings | All Settings hub | `/ui/settings/all` | — | Built with deviations | shell `pro_settings_all` (shell/ui/urls.py:6); nav (nav:324) | first wave | Pro counts "53 in total". The fork's hub lists only the fork's pages. |
| Settings | Feature Flags (67 flags in 7 areas, incl. the Custom Fields conversion and the Locations Data Migrations panels) | `/ui/settings/feature-flags` | internal | Not built (owner decision Q18) | — | platform-settings.md:315; IG:195 (excluded 2026-11-18) | Not built by decision: no Feature Flags page and no per-feature flags; a feature that needs a switch gets a superuser-only setting on its own page (Q18, IG:195). Pro's REST: `/api/v2/defectdojo_information/feature_flags/`. (Audit 2026-12-14: was Missing.) |
| Settings | System › System Settings | `/ui/settings` | — | OSS-equivalent | OSS `system_settings`; nav (nav:326) | — | — |
| Settings | System › Appearance | `/ui/settings/appearance` | internal `appearance` | Built with deviations | shell `pro_settings_appearance`, `pro_settings_appearance_colors` (shell/ui/urls.py); `dojo/pro/shell/appearance.py`, model `pro_shell.InstanceTheme`; the override block in `pro/shell/_nav.html`; nav `system.appearance` | platform-settings.md:688; IG:198; PROGRESS "Appearance instance colours" | Theme (per account), Primary, Surfaces, Text, Components, Operational Status (per mode) and Severity, Risk, Grade, CVSS (shared) colours for superusers, Use Preset, per-card reset and Reset All Colors, read-only Legibility (4.5:1 text, 3:1 primary), pghistory audit. No Legacy preset (owner decision 2026-11-12) and no Neutral Palette card (no answer on Neutral Tint); colours render from the rail include, so pages without the shell rail keep the preset. |
| Settings | System › Announcement Banner | `/ui/settings/announcement-banner` | — | OSS-equivalent | OSS `configure_announcement` (nav:331) | — | — |
| Settings | System › Login Banner | `/ui/settings/login-banner` | — | OSS-equivalent | OSS `configure_banner` (nav:333) | — | — |
| Settings | System › Email (SMTP, Test Connection) | `/ui/settings/email` | — (perm TunerView) | Built with deviations | governance `pro_settings_email` (governance/ui/urls.py); nav `system.email`; `EMAIL_BACKEND` `dojo.pro.governance.mail.email_backend` (one `Pro:` line in settings.dist.py) | platform-settings.md:416; IG:196; PROGRESS "Email settings" | Editable as on the demo (Q22): password encrypted and write-only, `DD_EMAIL_URL` overrides the saved values and the page says so, Test Connection sends a test email from Celery to the requester's own address. Superuser only. Missing: Pro's `/api/vue/email_settings/initial/` contract. |
| Settings | UI Defaults › Form Configuration | `/ui/settings/form-configuration` | — (perm FormConfigurationEdit) | Built with deviations | shell `pro_form_configuration` (`/settings/form-configuration`, shell/ui/urls.py; `dojo/pro/shell/form_config.py`, model `pro_shell.FormConfiguration`); nav `ui_defaults.forms`; OSS forms wrapped from `ShellConfig.ready()` plus one `Pro:` line in `dojo/templates/dojo/form_fields.html` | PROGRESS "Form Configuration" | Superuser only (stands for FormConfigurationEdit). One configuration per form (Pro lists named configurations). Allow-listed fields only; Always Required computed; Disabled removes the field (posted values ignored, stored values kept); REST API unaffected. Custom fields on the forms, in-place editors and per-group configurations shown unavailable. No flag (Q18). |
| Settings | UI Defaults › Sidebar Presets | `/ui/settings/sidebar-preferences` | `sidebar_presets` | Built with deviations | shell `pro_sidebar_presets`, `pro_sidebar_preset`, `pro_sidebar_preset_use`, `_delete`, `_duplicate` (`/settings/sidebar-preferences`, shell/ui/urls.py; `dojo/pro/shell/presets.py`, model `pro_shell.SidebarPreset`); nav `ui_defaults.sidebar_presets`; hiding in `services.build_nav` | PROGRESS "Sidebar Presets" | Presets are named sets of hidden sidebar entries, either shared or personal. No flag (Q18). Personal presets for any user, shared ones managed by superusers only; hiding runs after permission filtering and never grants (pages stay reachable by URL); a hidden pinned page leaves Pinned until shown again. No instance default, Default Profiles or Restrict Layout Customization (5.1), no User Profile picker (OSS page: a 'Your Sidebar' card on the presets page instead), no REST API. |
| Settings | UI Defaults › Defaults (Instance Defaults, Default Profiles; `/ui/settings/layout-defaults` and `/default-profiles` redirect here) | `/ui/settings/defaults` | — | Built with deviations (P5 5.1) | shell `pro_layout_defaults` and `pro_default_profile_create`, `pro_default_profile`, `_delete`, `_move` at `settings/layout-defaults` (shell/ui/urls.py:25-33; Pro serves `/ui/settings/defaults`); nav `ui_defaults.defaults` (nav:522) | platform-settings.md:614 (as "Layout Defaults"); IG:197 (decided 2026-11-20); PROGRESS "Defaults and Default Profiles, Default Landing Page" | (Audit 2026-12-14: was Missing.) Covers Restrict Layout Customization, Instance Landing Page, default dashboards, page layouts, sidebar presets and table views, plus ranked per-group and per-user profiles (per-group in RBAC mode only, RBAC R4). |
| Settings | Users & Permissions › Users | `/ui/user/active` | — | OSS-equivalent | OSS `users` (nav:337) | — | Permission Audit, bulk Add To / Remove From and the user Access tab belong to Access Administration (§1.8). The read-only Permission Audit and Access pages are built as Pro pages of their own (PROGRESS "Access Administration"); bulk Add To / Remove From are built on the Permission Audit page in RBAC mode (R5a), not as a mode of the OSS Users list. |
| Settings | Users & Permissions › Groups | `/ui/group/all` | — | Built with deviations (RBAC mode only) | OSS 3.5 hands RBAC over to Pro (`dojo/db_migrations/0268_release_authorization_to_pro.py`; `dojo/urls.py:113-142`); rbac `pro_groups`, `pro_group`, `pro_group_history` and the POST routes (rbac/ui/urls.py, ui/group_views.py, reads in pages.py); the asset, organization and user page cards through the template overlay (rbac/overlay.py, overlay_templates/); nav `users_permissions.groups`, shown only while `DD_PRO_RBAC_ENABLED` is set; `member_services.py`; API `dojo_groups`, `dojo_group_members`, `global_roles`, `product_members`, `product_groups`, `product_type_members`, `product_type_groups` (rbac/api/member_views.py) | identity.md:658; IG:222; rbac.md §5 R3a, R3b; PROGRESS "RBAC membership and group services and APIs, R3a", "RBAC Groups pages and member cards, R3b" | Pages and APIs answer 404 while RBAC mode is off. The group page has Overview (details, Configuration Permissions), Members and Access tabs; the demo's Default Profile and Owned Content tabs are not built (R4 assigns Default Profiles to groups from the Defaults page; Owned Content is R5), and the demo's "Automation Identity" is not built. R4 adds a superuser-only "Default Group for New Users" card on All Groups (upstream's System Settings default group, role and email pattern; RBAC mode only). Group History lists the R3a pghistory events (configuration-permission changes are not recorded). Add Member offers only users the actor may see (`get_authorized_users`). |
| Settings | Users & Permissions › Unowned Content | `/ui/settings/unowned-content` | `group_ownership` | Built with deviations (RBAC mode only) | rbac `pro_unowned_content`, `pro_unowned_content_transfer` (rbac/ui/urls.py, ui/ownership_views.py; `dojo/pro/rbac/ownership.py`, side table `ContentOwner`); nav `users_permissions.unowned_content` (superusers) | rbac.md §5 R5a; PROGRESS "RBAC Unowned Content and Access Administration group parts, R5a" | Superusers only; with RBAC off the page says it is unavailable. Kinds: Rules, Report Templates, Blocks, Themes, Report Schedules, Webhook Receivers (this fork has no notification webhooks, connections or ticket templates with owners). Transfer to a group (its Owners and Maintainers then manage) or the instance; transferred rules, schedules and receivers are turned off. No group automation identity: a transferred rule or schedule runs as whoever saves it next. No Owned Content tab on the group page, no Owned By at creation; schedules are their own kind. |
| Settings | Users & Permissions › Roles | `/ui/settings/roles` | — | Built with deviations (RBAC mode only) | rbac `pro_roles`, `pro_roles_data`, `pro_roles_catalog` (rbac/ui/urls.py); API `roles` (rbac/api/urls.py); nav `users_permissions.roles`, shown only while `DD_PRO_RBAC_ENABLED` is set | identity.md:658; rbac.md §5 R2; PROGRESS "RBAC Roles page and Roles API, R2" | A 404 while RBAC mode is off. Catalog from OSS ids only: the Risk Acceptance row, every Global Feature, Group Content and Configuration row and the Pro-only Additional Permissions are omitted (PROGRESS lists them); no “Assignable by Non-superusers”; the Users count links to the role's global holders the viewer may see (`pro_role_users`, R3b). |
| Settings | Users & Permissions › Service Users | `/ui/settings/service-users` | `service_users` | Built with deviations | identity `pro_service_users` (identity/ui/urls.py), `/api/v2/service_users/` (identity/api/service_users.py); nav `users_permissions.service_users`; `ServiceUserTokenAuthentication` (the `# Pro: Service Users (4.1)` line in REST_FRAMEWORK) | PROGRESS "Service Users" | Q6 (decided 2026-11-18). No flag (Q18); superusers only; no Group / Global Role columns, Group Automation identities, Add Access picker (`manageable_targets`) or OAuth client-credentials exchange (`/api/v2/oauth/token/`); access through OSS Authorized Users; service users still listed on the OSS Users page and pickers. |
| Settings | Finding Workflow › Dedupe Pools | `/ui/settings/dedupe-pools` | — | Built with deviations | workflow `pro_dedupe_pools` (workflow/ui/urls.py); nav `finding_workflow.dedupe_pools`; hooks `dojo/pro/workflow/dedupe.py` (the `# Pro: Dedupe Pools` block in settings.dist.py) | prioritization.md:776; IG:213 (decided); PROGRESS "Dedupe Pools" | Same Tool only (Cross Tool waits for Matching Configuration); false-positive history not widened (decided off, Owner answers 2026-11-19); no subtree/rule assignment; Apply Now and Reset External Links run in the background, one run per pool at a time, each acknowledgement once. |
| Settings | Finding Workflow › Matching Configuration | `/ui/settings/matching-configuration` | — | Built with deviations | workflow `pro_matching_configuration` (workflow/ui/urls.py); nav `finding_workflow.matching_configuration`; hook `dojo/pro/workflow/matching.py` (the `# Pro: Matching Configuration` line in settings.dist.py) | prioritization.md:846; IG:214 (decided); PROGRESS "Matching Configuration" | Same Tool hash fields per tool, Review Impact, background rehash with Rehash Progress; algorithm read-only and Cross Tool, Reimport and Grouping cells unavailable (need owner decision / not feasible through the hooks); the global dedup algorithms (§1.8) are not built (cross-organization matching without a pool needs an owner decision); editor in a drawer instead of Pro's dialog. |
| Settings | Finding Workflow › Finding Enrichment | `/ui/settings/finding-enrichment` | — | Built with deviations | prioritization `pro_finding_enrichment` (prioritization/ui/urls.py:18-19); nav (nav:341) | first wave | Pro's vulnerability-alias feed is missing (prioritization.md:361, OSV). |
| Settings | Finding Workflow › Reachability Probe (and the Exposure card on the asset view) | `/ui/settings/reachability-probe` | `asset_exposure` | Locked/stub in fork | nav `finding_workflow.reachability_probe` locked after Matching Configuration (shell/navigation.py); asset Exposure card `pro/prioritization/_asset_exposure_card.html`, rendered by `record_custom_fields` on asset pages; the fork's reachability is scanner evidence only (`api/v2/reachability/verdicts/`) | none | It needs a deployed network probe. Q9. The §4 "Keep locked" presentation is built (2026-12-14): the nav item is a LOCKED non-link and the Exposure card shows Unavailable, both with the reason "Needs a deployed network probe, which this edition does not have." (PROGRESS audit 2026-12-14 (d)4). |
| Settings | Finding Workflow › Service Level Agreements (incl. Criticality to SLA mapping, risk-based SLAs) | `/ui/sla/all` | — | Built with deviations | prioritization `pro_sla_list` (prioritization/ui/urls.py), `FINDING_SLA_PERIOD_METHOD` hook (prioritization/sla.py); nav `finding_workflow.sla`; OSS `sla_config` pages stay reachable | prioritization.md:430; IG:211 (decided 2026-11-18); PROGRESS "Risk-based SLA and Criticality to SLA" | Risk-based SLAs sit behind a superuser-only switch on the page, off by default. No REST API, no SLA start policy, no VDR/PAIN fields. |
| Settings | Finding Workflow › Framework Presets (UK Cyber Essentials, Essential Eight) | `/ui/settings/framework-presets` | `framework_presets` | Built with deviations | compliance `pro_framework_presets` `settings/framework-presets`, `pro_framework_preset_preview` `<key>`, `pro_framework_preset_apply` `<key>/apply`, `pro_framework_preset_application` `applications/<id>` (+ `/revert`; compliance/ui/urls.py); nav `finding_workflow.framework_presets` (superusers, BETA) | platform-settings.md "Framework Presets"; PROG "Framework Presets" | Q18: superuser-only, no flag. Values from the current NCSC and ASD texts (CE v3.3; E8 November 2023, three asset-class SLA configurations per level), not Pro's. Updates an existing configuration only behind a confirm step when it is the default or in use; never moves an asset. No checks, response policy, tag conventions, import/export or scopes; previews are not recorded. |
| Settings | Finding Workflow › Remediation Center settings | `/ui/settings/remediation-center` | `remediation_center` | Built (matches Pro) | `pro_remediation_settings` (remediation/ui/urls.py:18); nav (nav:347) | first wave | — |
| Settings | Finding Workflow › Prioritization Engines | `/ui/prioritization-engine/all` | — | Built with deviations | `pro_prioritization_engines` (prioritization/ui/urls.py:7-17); nav (nav:350) | first wave | The edit form shows "Use recommended" rather than pre-filling silently. The correlation multiplier is disabled. |
| Settings | Finding Workflow › Mitigation Policies | `/ui/mitigation-policy/all` | — | Built with deviations | workflow `pro_mitigation_policies` (workflow/ui/urls.py); nav `finding_workflow.mitigation`; API `mitigation_policies`; finding card (one `{# Pro: #}` include) | prioritization.md:614; PROGRESS "Mitigation Policies" | The seeded General policy is the default only on a fresh install. No Mitigation Policy column on OSS finding lists and no finding serializer field (OSS edits). A card replaces Pro's Finding Overview tab. |
| Settings | Configuration › Custom Fields | `/ui/settings/custom-fields` | `custom_fields` | Built with deviations | custom_fields `pro_custom_fields` (custom_fields/ui/urls.py); nav `configuration.custom_fields`; API `custom_fields/definitions`, `custom_fields/values`; Custom Fields card on the finding, asset and engagement pages (one `{# Pro: #}` include each) | prioritization.md:723; IG:212 (decided); PROGRESS "Custom Fields" | No feature flag (owner decision). Cards for Findings, Assets and Engagements only; the other three record types through the API. No computed fields, no list columns or filters, no create/edit form fields, no rule nodes. DojoMeta is not converted. |
| Settings | Configuration › Environments | `/ui/environment/all` | — | OSS-equivalent | OSS `dev_env` (nav:356) | — | — |
| Settings | Configuration › Platforms, Lifecycles, Origins | `/ui/platform/all`, `/ui/lifecycle/all`, `/ui/origin/all` | — | OSS-equivalent | OSS `product_platforms`, `product_lifecycles`, `product_origins` (`dojo/product_attributes/ui/urls.py:7-17`); nav `configuration.platforms`, `configuration.lifecycles`, `configuration.origins` (nav:617-625) | prioritization.md:672 | Nav items added (P1 1.2). (Audit 2026-12-14: was Partial.) |
| Settings | Configuration › Regulations, Note Types, Test Types, CI/CD Infrastructure | `/ui/regulation/all`, `/ui/note-type/all`, `/ui/test-type/all`, `/ui/cicd-infrastructure/all` | — | OSS-equivalent | OSS `regulations`, `note_type`, `test_type`, `cicd_infrastructure` (nav:358-365) | — | — |
| Settings | Configuration › Tool Types, Tool Configurations (DEPRECATED) | `/ui/tool-type/all`, `/ui/tool-configuration/all` | — | Removed upstream | Upstream 3.6.0 removed OSS `tool_type`, `tool_config` and `tool_product`; the fork's nav items went with them (upstream 3.6.0 merge) | — | — |
| Settings | Notifications › Personal, System, Template | `/ui/notifications/{personal,system,template}` | — | OSS-equivalent | OSS `notifications`, `system_notifications`, `template_notifications` (nav:384-390) | — | — |
| Settings | Operations › Audit Logs (and Legacy Audit Logs) | `/ui/audit-log/all`, `/ui/audit-log/legacy` | — | Built with deviations | governance `pro_audit_log` (governance/ui/urls.py:6-9); nav (nav:396) | identity.md:49; PROG:36 | There is no "View Legacy Audit Logs" link. OSS keeps per-object history (`action_history`) instead. |
| Settings | Operations › Usage Logs | `/ui/usage-log/all` | — | Built with deviations | `pro_usage_log` (governance/ui/urls.py:10-12); nav (nav:398) | identity.md:322, :361 | Bulk finding deletes are not metered because upstream has no hook for them (`dojo/pro/governance/constants.py:87-88`). |
| Settings | Operations › Scan Cadence (policies, asset status, attestation) | `/ui/scan-cadence` | `scan_cadence` | Built with deviations | compliance `pro_scan_cadence` (compliance/ui/urls.py); nav `operations.scan_cadence`; beat `pro-scan-cadence-evaluate-hourly`; REST API `compliance/api/scan_cadence.py` (mounted from compliance/ui/urls.py); widget `scan_cadence` (dashboards/widgets.py) | platform-settings.md:475; PROGRESS "Scan Cadence" | Page, evaluator, overdue alerts and attestation built as on the demo (deviations in PROGRESS). Pro's `/api/v2/scan_cadence_policies/`, `/api/v2/scan_cadence_status/` and `.../attestation/` and the dashboard widget built 2026-12-14 (PROGRESS "Scan Cadence and Ingestion Health REST APIs and dashboard widgets"; API shapes from the Pro demo's public v2 schema, the widget's payload is the fork's). |
| Settings | Operations › Ingestion Health (zero-finding anomalies against a 30-day baseline) | `/ui/settings/ingestion-health` | `ingestion_health` | Built with deviations | ingestion `pro_ingestion_health` (ingestion/ui/urls.py); nav `operations.ingestion_health`; beat `pro-ingestion-health-check-hourly`; REST API `ingestion/api/views.py` (mounted from ingestion/ui/urls.py); widget `ingestion_health` (dashboards/widgets.py) | PROGRESS "Ingestion Health" | Page, hourly check (connectors, scheduled rules, API import streams), anomalies, acknowledgement, thresholds, alerts, Upstream link and tile message built as in Pro's docs and on the demo (deviations in PROGRESS: GET never writes, a superuser setting replaces the flag). Pro's read-only `/api/v2/ingestion_health/sources/` (list, detail, anomalies) and the Ingestion Health Status dashboard widget built 2026-12-14 (PROGRESS "Scan Cadence and Ingestion Health REST APIs and dashboard widgets"; the API's list never queues a check, and only Pro's kind, status, search and o filters). Still missing: an Ingestion Health notification type of its own and saved table views. |
| Settings | Operations › Celery Status | `/ui/settings/celery-status` | `celery_status` | OSS-equivalent | OSS `celery_status` (nav:400), superuser | — | — |
| Settings | License & Support › License Manager | `/ui/license` | — | Not applicable | — | — | It manages the vendor's licence and quotas. This fork has no licence. |
| Settings | License & Support › Version Manager | `/ui/version` | — | Not applicable | — | — | It is the vendor's update channel. The fork follows upstream releases. |
| Settings | License & Support › Support (and the airgapped variant) | `/ui/cloud/support` | `support_hub`, `support_hub_airgapped` | Not applicable | none: the OSS `support` page and the "License & Support" nav group are removed (owner decision 2026-12-09) | PROG:171 | Pro's customer support portal (requests, voting). |

### 1.8 Off-nav pages, cross-cutting UI and flags that change behaviour

| Pro area | Feature | Pro route | Pro flag | Fork status | Fork location | Spec / PROGRESS ref | Gap / note |
|---|---|---|---|---|---|---|---|
| Cross-cutting | Global search / command palette (⌘K) | any page | — | Built | shell `pro_shell_search` (shell/ui/urls.py:36) | platform-settings.md:574 | The Locations tab is built (P1 1.3): `SEARCH_TYPES` includes `"location"` (`dojo/pro/shell/constants.py:35`), searched only while Locations is on. (Audit 2026-12-14: was Partial.) |
| Off-nav | Full search results page | `/ui/search` | — | OSS-equivalent | OSS `simple_search` (`dojo/search/urls.py`) | — | Pro's `tag:`, `id:`, `product-tag:` and `vulnerability_id:` operators come from OSS search. |
| Cross-cutting | Keyboard Triage | `/ui/finding/triage/` | `keyboard_triage` | Built with deviations | workflow `pro_finding_triage` (`/finding/triage`, workflow/ui/urls.py); Triage button `{# Pro: #}` include in `findings_list_snippet.html` | PROGRESS "Keyboard Triage" | Q17. No key changes a finding; notes go through the OSS notes API. Description and Mitigation shown as plain text; no feature flag (Q18). |
| Cross-cutting | Inline Editing on view pages | `/ui/finding/view/:id` | `inline_edit` | Built with deviations | workflow `pro_finding_inline_edit` (`PATCH /finding/<id>/inline-edit`, workflow/ui/urls.py); `{# Pro: #}` include in `view_finding.html` | PROGRESS "Inline Editing on the finding page" | Q17. Finding page only: Title, Tags, Severity, Planned Remediation Date, Description (OSS has no Assignees); saved through the OSS FindingSerializer and perform_update; a stale version is refused (409); the page reloads after a save; no feature flag (Q18). |
| Cross-cutting | Multilingual UI (account-menu Language) | menu | `multilingual_ui` | Built with deviations | `pro_shell_language` (shell/ui/urls.py:10; `shell/ui/views.py:119-135`) over OSS `LANGUAGES` (`dojo/settings/settings.dist.py:421`) | — | The locale list is OSS's, not Pro's 24. Translations of the Pro pages were not checked. |
| Cross-cutting | What's New panel | menu | `whats_new_panel` | Built with deviations | shell `pro_shell_whats_new` (`/shell/whats-new`, shell/ui/urls.py); notes `dojo/pro/shell/whats_new.json`, schema and loader `dojo/pro/shell/whats_new.py`; seen state `whats_new_seen` in the shell prefs; menu item and footer button in `shell.js` | PROGRESS "What's New panel" | Q25: bundled JSON per fork release, no fetch. No flag (Q18). Plain text with an Open link to the page (no Markdown), no Deprecations tab; the footer button shows the entry count bounded to 9+. |
| Cross-cutting | In-App Walkthroughs | User Profile | `walkthroughs` | Missing | — | platform-settings.md, Deliberately not planned | Left out on purpose. Q26. |
| Cross-cutting | Default Landing Page (per user, instance default) | `/ui/landing` | `landing_page` | Built with deviations (P5 5.2) | shell `pro_landing` at `/landing` (shell/ui/urls.py:34) | platform-settings.md:614; PROGRESS "Defaults and Default Profiles, Default Landing Page" | Per-user and instance landing page. `/` still renders Home (command_center/ui/urls.py:6); only the first visit after sign-in without a `next` is forwarded. (Audit 2026-12-14: was Missing.) |
| Cross-cutting | Customizable Page Layouts | Organization, Asset, Engagement, Test, Finding and Risk Acceptance views | `page_layouts` | Built with deviations (all six object pages) | shell `PageLayout`/`PageLayoutDefault`, `dojo/pro/shell/page_layouts.py`, `pro_page_layouts` endpoints (`shell/page-layouts/<page>`), `{% pro_page_layout "<page>" %}` and `data-pro-card` attributes in `view_finding.html`, `view_product_type.html`, `view_product_details.html`, `view_eng.html`, `view_test.html` and `view_risk_acceptance.html`, `page-layouts.js` | PROGRESS "Customizable Page Layouts" (parts 2 and 3); platform-settings.md "Customizable Page Layouts" | Owner answers 2026-11-20. Arranges the cards the page already renders (order, width, minimum height, hidden) in Pro's JSON shape; no widget catalog. Finding in part 2; the other five pages in part 3 on the same engine. |
| Off-nav | User Profile | `/ui/user/profile` | — | OSS-equivalent | OSS `view_profile` | — | Pro's Walkthroughs, Landing Page, Sidebar Preset and Muted Records sections depend on the rows above. |
| Cross-cutting | Location Map (an asset's locations as a canvas) | `/ui/asset/:id/location/all/` | `location_map` | Built with deviations | attack_surface `pro_asset_location_map` (`asset/<id>/location/all`) with GET JSON `pro_asset_location_map_load`/`_expand`/`_stats` (attack_surface/ui/urls.py; `dojo/pro/attack_surface/location_map.py`); button in the Pro include `pro/hierarchy/_asset_detail_button.html` | remediation-explorer.md 'Location Map (P8 8.3)'; PROGRESS 'Location Map' | Q18: no flag, gated by `locations_enabled()`. Five regions (URLs, Source Code, Dependencies, Container Images, Certificates); 10 groups per region then one overflow summary node, Load pages of at most 100. No Cloud Resources/Domains/IP regions, no Choose Locations list. |
| Cross-cutting | Access Administration (Permission Audit, user Access tab, effective access) | `/ui/user/view/:id` | `access_administration` | Built with deviations (read-only; group parts and Add To / Remove From in RBAC mode, R5a) | identity `pro_user_access`, `pro_my_access`, `pro_permission_audit`, `pro_permission_audit_export` (identity/ui/urls.py; `dojo/pro/identity/access.py`); nav `users_permissions.permission_audit`, `system.my_access` | PROGRESS "Access Administration" | Q7 (decided 2026-11-18): read-only on OSS authorization; no flag (Q18). Role column, Global Roles and Groups shown as unavailable (OSS 3.5 has none); a page of its own instead of a tab on the OSS user page, and no Permission Audit mode on the OSS Users list (both OSS templates); no bulk Add To / Remove From, View As or Default Profile; archived access shown and marked. R5a (RBAC mode): Role column, Via Group, Global Roles, Groups table, the audit's Global Roles and Groups columns and CSV columns, Add To / Remove From through `member_services` (`pro_permission_audit_bulk`); a group the viewer cannot see is never named. |
| Cross-cutting | View As User (read-only impersonation, audited) | `/ui/user/view/:id` | `view_as_user` | Built with deviations (RBAC mode only, R5b) | rbac `pro_view_as_start` (`rbac/view-as/<uid>`, POST), `pro_view_as_stop` (`rbac/view-as/stop`, POST) (rbac/ui/urls.py, ui/view_as_views.py); `dojo/pro/rbac/view_as.py` with `ViewAsMiddleware` (one `Pro:` line in settings.dist.py MIDDLEWARE); button on identity `pro_user_access`; banner and Stop through the shell banner registry and shell.js | PROGRESS "RBAC View As User, R5b"; rbac.md §5 "R5b: built as follows" | Q7. Superusers only, never as a superuser, a disabled or a service user; read-only (every non-safe method, every data-changing SQL statement of a GET and every Celery publish refused; the user's own credential pages refused); one hour, server-enforced; audited in Diagnostics by id. Started from the OSS user page (one `Pro:` line in `view_user.html`, owner decision 2026-12-02); the Pro Access page no longer offers it. |
| Off-nav | Legacy and filtered routes (`/ui/product-type/all/`, `/ui/product/all/`, `/ui/endpoint/all/`, `/ui/user/all`, `/ui/finding/verified/`, `/ui/finding/duplicate/`, `/ui/user/global-owners`) | as listed | `locations` disables `/ui/endpoint/all/` | OSS-equivalent | OSS `product_type`, `product`, endpoint pages, `users`, `verified_findings`, All Findings with the Duplicate filter (`dojo/finding/ui/filters.py:89`) | — | Global Owners needs RBAC. |
| Off-nav | Offboarding export | `/ui/settings/offboarding-export` | route guard | Not applicable | — | — | It returns Pro's 404 for the demo admin. Its purpose and guard are unknown. |
| Findings and Triage flags | Vulnerability Response Policies | — | `vulnerability_response` | Not built (feature flags excluded) | — | prioritization.md:430 (closest); PROGRESS "Risk-based SLA and Criticality to SLA" | A FedRAMP VDR response-standard engine (`/api/v2/response_policies/`, timeframe matrix by impact, reachability, exploitability and authorization level) with no page in Pro's nav. It also needs internet-reachability evidence the fork lacks. |
| Findings and Triage flags | Risk Acceptances 2.0 (lifecycle, assignees, decisions) | — | `risk_acceptance_workflows` | Missing | — | platform-settings.md, Deliberately not planned | Q27. |
| Findings and Triage flags | Global Component / Vulnerability ID / Locations Deduplication | — | `global_component_dedup`, `global_vulnerability_id_dedup`, `global_locations_dedup` | Missing | — | prioritization.md:846 (global algorithms "not feasible" through the existing hooks); PROGRESS "Matching Configuration" | Considered with Matching Configuration (3.6) and not built: in Pro they are Same Tool algorithms matching across every asset unless pooled, i.e. across organizations without a pool, which needs an owner decision (IG:214 covers hash fields only; Q18 excludes feature flags). |
| Findings and Triage flags | Restrict Triage Engine Emails to DefectDojo Users | — | `restrict_outbound_email` (Pro's safeguard, on) | Built | `dojo/pro/rules/recipients.py:1-29`; setting `restrict_email_to_users` (`dojo/pro/rules/models.py:291`), changed through `rules/services.py:302` `update_settings` | PROGRESS "Restrict Triage Engine emails to DefectDojo users" (P1 1.1) | On by default; a superuser can turn it off under Triage Engine Settings (Q16). Checked when a rule is saved and again at delivery. (Audit 2026-12-14: was Missing.) |
| Assets and Locations flags | Locations (Endpoints to Locations) and its Data Migrations panel | — | `locations` (env `V3_FEATURE_LOCATIONS`) | OSS-equivalent | OSS setting; Pro pages gated by `locations_enabled()` (nav:96-99); Migrate Endpoints nav item (nav:287) | PROG:61 | Pro puts the migrations on the Feature Flags card, and the fork has a nav item for them (an owner decision). |
| Assets and Locations flags | Organization / Asset Relabeling | — | `v3_relabel` (env) | OSS-equivalent | OSS `DD_ENABLE_V3_ORGANIZATION_ASSET_RELABEL` (`dojo/settings/settings.dist.py:330`, `:779`) | — | — |
| Assets and Locations flags | Asset Identity (aliases on the asset view) | asset view card, `/asset/<id>/identity` | `asset_aliases` | Built | Asset page card include `_asset_detail_rows.html`, `/asset/<id>/identity` management page, REST API `/api/v2/asset_aliases/` and `/api/v2/asset_aliases/vocabulary/` | remediation-explorer.md "Asset Identity (aliases) and Imports Follow Renames and Moves" | Q13. `AssetAlias` and `FormerName` side tables audited via pghistory. Auto-tracks renames and moves (180-day window). |
| Assets and Locations flags | Imports Follow Renames and Moves | `/settings/asset-identity` | `import_name_tolerance` | Built | Superuser switch `import_name_tolerance` in `AssetIdentitySettings` at `/settings/asset-identity` (default off); resolver called via single `Pro:` touch in `auto_create_context.py` and in connectors `auto_map_record` | remediation-explorer.md "Asset Identity (aliases) and Imports Follow Renames and Moves" | Q13, Q18. Off by default. Ambiguity refused with ValidationError. |
| Assets and Locations flags | Deeper Hierarchy Cleanup | — | `advisor_hierarchy_cleanup` | Built with deviations | h9 Possible Duplicates with `pairs/{pair}/`, `not_copies/`, `restore/`; `groups/{gid}/name/`, `rows/{row}/name/`; `label/`, `health/precision/`, `health/shadow/` (hierarchy/ui/urls.py, P8 8.4) | remediation-explorer.md "Deeper Hierarchy Cleanup (P8 8.4)"; PROG "Deeper Hierarchy Cleanup" | Q18: no flag. Not built (404 with the reason): `placement/`, `discovery/` (h1: no connector placement options), `prevention/` (Keep It Tidy: the Rules Engine acts on findings only), `health/organize/` (AI run), `health/telemetry/` (no event log). No merge or deduplication pool for pairs; group names never land in an existing asset; rows are never in_review. |
| Assets and Locations flags | Connector Location Inventory | — | `connector_locations` | Built with deviations | `pro_connectors.ConnectorLocation` (migration 0011), `connectors.locations.reconcile`, `Fetcher.locations()`; Wiz reports the resources of its open Issues and Vulnerability Findings; Google Cloud projects still come from the records | connectors-import.md 'Connector Location Inventory (P8 8.5)'; PROG "Connector Location Inventory" | Q18: no flag and no `DD_CONNECTORS_ASSET_LOCATIONS` switch. Mitigated, never deleted; 10,000 per record. Wiz's own inventory (`cloudResources`) needs a new scope (owner decision); GitHub and GitLab record nothing, as in Pro. |
| Compliance and Regulatory flags | Component Support Metadata | — | `component_support_metadata` | Built with deviations (P7 7.7) | manual Set Support Metadata (`pro_dependency_support`, attack_surface/ui/urls.py:22; `dojo/pro/attack_surface/models.py:45-62`); SBOM reading in `dojo/pro/attack_surface/sbom.py` (e1a17c300) | PROG:58; remediation-explorer.md "Component Support Metadata from SBOMs (P7 7.7)" | CycloneDX and SPDX imports fill supplier, author, support level and end of support (manual > SBOM > none per field); the FDA CycloneDX export carries them. SPDX annotations and licences are not read. (Audit 2026-12-14: was Partial.) |
| Compliance and Regulatory flags | Regulatory Profile (CRA class, critical function, support period, security contact) | asset view tab | `regulatory_profile` | Built with deviations | compliance `pro_regulatory_profile` `regulatory/profile/<product_id>` and `pro_regulatory_settings` `settings/regulatory-profiles` (compliance/ui/urls.py); Asset page card `{% regulatory_profile_card %}`; API `/api/v2/regulatory_profiles/` (compliance/api/urls.py); nav `configuration.regulatory_profiles` (superusers) | PROG "Regulatory Profile"; platform-settings.md "Compliance records" | Q18: a superuser setting replaces the BETA flag (off by default; 403 "Regulatory profiles are not enabled." from the API). An Asset page card plus a page, not an asset tab. The PCI DSS fields and Confirm Scope are built (6.4, while the PCI DSS setting is on), and the FDA 524B fields (6.7, while the FDA Cyber Device Pack is in effect); `history` and `inventory` are not. Scan Cadence's "Only Critical or Important Functions" and Criticality to SLA (SLA Locked) read it while it is on. |
| Compliance and Regulatory flags | Certification Control Catalogs (ISO 27001 Annex A, SOC 2, NIS2) | regulatory views | `certification_catalogs` | Built with deviations | compliance `pro_cert_catalogs` `regulatory/certification`, `pro_cert_shared_evidence` `regulatory/certification/<product_id>`, `pro_cert_catalog_asset` `regulatory/certification/<product_id>/<catalog>`, `pro_cert_override|override_clear` `.../controls/<control_id>/override[/clear]`, `pro_cert_pack_generate` `.../generate`, `pro_cert_pack|pack_workbook|pack_delete` `regulatory/certification/packs/<id>[/workbook|/delete]`; nav `certification_catalogs` in ACT | platform-settings.md "Certification Control Catalogs: ISO 27001, SOC 2, NIS2"; PROG "Certification Control Catalogs (ISO 27001, SOC 2, NIS2)" | Q3: ISO/IEC 27001 Annex A (18) and SOC 2 (13) by control identifier with our own short summaries, never the standards' text; NIS2 (13) from the Directive's Articles 20, 21(2) and 23 in our own words. Q18: superuser Certification Catalogs setting, in effect only with Regulatory Profiles on. Evaluated by the 6.5 engine (CRA/DORA statuses unchanged); Shared Evidence lists each evidence rule once with the controls it answers across ISO, SOC 2, NIS2 and, while EU Evidence Packs is on, CRA and DORA. Pro shows an asset compliance tab with nine checks over seven frameworks; the fork has an ACT page, its own rules and catalogs, no PCI DSS or FDA columns, overrides and immutable dated packs shared with 6.5. |
| Compliance and Regulatory flags | Compliance (FedRAMP POA&M and ConMon, CMMC L2, NIST 800-53 coverage) | regulatory views | `compliance` | Built with deviations (parts A and B) | compliance `pro_fedramp_assets` `regulatory/fedramp`, `pro_fedramp_items` `regulatory/fedramp/<product_id>`, `pro_fedramp_item` `.../items/<finding_id>`, `pro_fedramp_profile` `.../profile`, `pro_fedramp_oscal` `.../oscal.json`, `pro_fedramp_snapshots|snapshot_generate` `.../snapshots[/generate]`, `pro_fedramp_snapshot|snapshot_workbook|snapshot_oscal|snapshot_delete` `regulatory/fedramp/snapshots/<id>[/workbook|/oscal.json|/delete]`, `pro_cmmc_asset` `regulatory/fedramp/<product_id>/cmmc`, `pro_cmmc_pack_generate` `.../cmmc/generate`, `pro_cmmc_override|override_clear` `.../cmmc/<control_id>/override[/clear]`, `pro_cmmc_pack|pack_workbook|pack_delete` `regulatory/fedramp/cmmc-packs/<id>[/workbook|/delete]`, `pro_fedramp_coverage` `regulatory/fedramp/<product_id>/coverage`; nav `federal_compliance` in ACT | platform-settings.md "Federal Compliance: FedRAMP POA&M and ConMon (P6 6.8 part A)" and its "Part B" subsection; PROG "Federal Compliance part A: FedRAMP POA&M, ConMon workbook, OSCAL POA&M" and "Federal Compliance part B: CMMC Level 2 (NIST SP 800-171 Rev. 2) and NIST SP 800-53 coverage" | Q3: FedRAMP POA&M Template v3.0 (2025-11-17) columns and 30/90/180-day clock, Integrated Inventory Workbook v3.1 columns, NIST OSCAL POA&M 1.1.3. Q18: superuser Federal Compliance setting, independent of Regulatory Profiles. Per-asset FedRAMP profile (one asset = one system boundary), one POA&M item per visible finding, deviations read-only Pending from false positives and risk acceptances, item details (point of contact, plan and milestones, vendor dependency), immutable monthly snapshots with the workbook and OSCAL JSON, live OSCAL export. Pro shows these as asset compliance tabs with aggregated items, editable deviations, async snapshots with SHA-256 and schema validation, and CMMC/Coverage tabs; the fork has an ACT page and no REST API. Part B: CMMC Level 2 as the 110 NIST SP 800-171 Rev. 2 requirements (32 CFR 170.2) on the shared evidence engine with 32 CFR 170.24 points, 6 automatic rules (3.11.2, 3.11.3, 3.12.2 from POA&M items, 3.12.3 from ConMon snapshots, 3.14.1, 3.14.3), overrides, dated packs and an estimated score (Not Assessed subtracted, no partial credit, 32 CFR 170.21 POA&M conditions), never an SPRS score; Coverage of 11 NIST SP 800-53 Rev. 5 controls with evidence rules, Appendix D CMMC links and same-evidence catalog links instead of Pro's per-control finding counts; POA&M Controls = RA-5 for imported scan findings; CMMC in Shared Evidence. |
| Compliance and Regulatory flags | EU Evidence Packs (CRA, DORA) | regulatory views | `eu_evidence_packs` | Built with deviations | compliance `pro_eu_evidence` `regulatory/eu-evidence`, `pro_eu_evidence_asset_default|asset` `regulatory/eu-evidence/<product_id>[/<catalog>]`, `pro_eu_evidence_override|override_clear` `.../controls/<control_id>/override[/clear]`, `pro_eu_evidence_pack_generate` `.../generate`, `pro_eu_evidence_pack|pack_workbook|pack_delete` `regulatory/eu-evidence/packs/<id>[/workbook|/delete]`; nav `eu_evidence_packs` in ACT | platform-settings.md "EU Evidence Packs: CRA and DORA"; PROG "EU Evidence Packs (CRA, DORA)" | Q3: catalogs (CRA 30, DORA 27 controls) authored from EUR-Lex in our own words. Q18: superuser EU Evidence Packs setting, in effect only with Regulatory Profiles on. Pro shows it as an asset compliance tab with named assessments, OSCAL output and five states; the fork has an ACT page, one live view per asset and catalog, Evidence Present/Gap/Not Applicable/Manual, assessor overrides with justification, and immutable dated packs (printable page, xlsx). |
| Compliance and Regulatory flags | FDA Cyber Device Pack (FD&C Act 524B) | asset view | `fda_cyber_device_pack` | Built with deviations | compliance `pro_fda_devices` `regulatory/fda`, `pro_fda_device_default` `regulatory/fda/<product_id>`, `pro_fda_asset` `regulatory/fda/<product_id>/<catalog>`, `pro_fda_inventory` `.../inventory`, `pro_fda_sbom` `.../sbom.cdx.json`, `pro_fda_override|override_clear` `.../controls/<control_id>/override[/clear]`, `pro_fda_pack_generate` `.../generate`, `pro_fda_pack|pack_workbook|pack_delete` `regulatory/fda/packs/<id>[/workbook|/delete]`; Regulatory Profile FDA fields; nav `fda_cyber_device_pack` in ACT | platform-settings.md "FDA Cyber Device Pack: FD&C Act section 524B (P6 6.7)"; PROG "FDA Cyber Device Pack (FD&C Act section 524B)" | Q3: our own 18-control catalog from section 524B (21 U.S.C. 360n-2) and the FDA guidance of 2026-02-03. Q18: superuser FDA Cyber Device Pack setting, in effect only with Regulatory Profiles on. Applies to assets whose profile marks them a cyber device. Component inventory from the viewer's findings and Attack Surface Dependency records, whose supplier, author and support fields CycloneDX/SPDX imports fill since 7.7 (Package Analysis 7.8 and Pro's PSIRT inventory not built); CycloneDX 1.6 JSON export only (no SPDX, VEX or VDR); delivery-to-field time shown as not recorded. Shared Evidence lists FDA controls for cyber devices. Pro assesses it inside the asset compliance view with OSCAL artifacts; the fork has an ACT page, overrides and immutable dated packs shared with 6.5. |
| Compliance and Regulatory flags | Supply Chain Security (OSSF malicious packages, licence policy, allow/warn/block API) | dependency views | `supply_chain` | Built with deviations | supply_chain `pro_supply_chain_settings` `settings/supply-chain` (superusers; Sync Now, Evaluate Now), `pro_supply_chain_license_policies` `settings/supply-chain/license-policies` (+ new, edit, delete); API `POST /api/v2/supply_chain_evaluate/`, `GET /api/v2/supply_chain_malicious_packages/`, `GET /api/v2/supply_chain_malware_feed/`, `/api/v2/supply_chain_license_policies/`; beat `pro-supply-chain-nightly`; nav `configuration.supply_chain`, `configuration.license_policies` | ai-sensei.md "Supply Chain Security (P7 7.6)"; PROG "Supply Chain Security" | Q4: nightly OSV download through `utils_ssrf`, one "Supply Chain Security" test per asset (Pro: "Supply Chain Policy"), match on ecosystem, name and version. Q18: superuser switch, off by default (Pro's flag; the demo has it on but its feed is empty). Pro has no Supply Chain page (API and findings only); the fork adds the settings and License Policies pages. No licence findings (no component licence is stored), no Package Analysis or alert policies (7.8), no mirror setting or `load_malware_feed`. Follow-ups (bed8f3988): nested JSON skipped or refused, apply by content hash in bounded chunks, first-time evaluation serialised per asset. |
| Compliance and Regulatory flags | Package Analysis (npm and PyPI code inspection) | dependency views | `supply_chain_package_analysis` (OFF on the demo) | Missing | — | none | It sends package names to public registries and needs Sensei. Q5. |

### 1.9 Fork features with no Pro counterpart

| Fork feature | Location | Note |
|---|---|---|
| Metrics group: Classic Dashboard, Metrics Dashboard, critical asset, organization, counts, tag counts, simple and engineer metrics (OSS) | nav:136-144 | Pro turns off the classic dashboard when Dashboards 2.0 is on, and has no Metrics group. |
| Report Builder (OSS) | nav:152 | Pro has no classic report builder in its nav. |
| Export OpenVEX | rules `pro_openvex_export` (rules/ui/urls.py:24); nav:237 | There is no OpenVEX item in Pro's Triage Engine group. |
| Program Insights Estimates nav item | nav:367 (PROG:5) | Pro's Configuration group has no such item. |
| Jira and GitHub configuration pages (OSS) under Configuration | nav:371-375 | Pro reaches these through Downstream Connectors. |
| Notification Webhooks (OSS) | nav:391 | Pro's Notifications group has three items. Pro lists Webhook in its messaging catalog. |
| Engagements "by asset" (OSS) | nav:301 | Pro has Active and All only. |
| Migrate Endpoints | nav:287 (PROG:61, owner request) | Pro has this on the Locations Feature Flags card. |
| My MCP clients page and MCP OAuth 2.1 server | mcp_oauth `pro_mcp_my_clients` (mcp_oauth/ui/urls.py:16); `.well-known/*` | PROG:46. Not seen in the Pro capture. |
| ~~Vulners upstream connector (OSS-only) and the OSS `api_*` importers offered as connectors~~ | removed with the upstream 3.6.0 merge (upstream removed the importers) | connectors-import.md:9. |
| GitLab security reports connector (proposed) | — | IG:186 (open). Not built. |
| Pinned sidebar section that unfolds when a page is pinned | shell | PROG:56. Pro does not unfold it. |
| Add Organization permission carve-out (local OSS fix) | `dojo/authorization/` | PROG:43. |

---

## 2. Coverage summary

Counted over the rows of section 1.1-1.8 (one row per Pro feature or flag after deduplication). A row that bundles
several Pro pages (PSIRT's 10 pages, the 6 Findings lists, and similar) counts once.

### 2.1 By status

Recounted by the 2026-12-14 audit over the corrected rows (the earlier counts, taken at `19dbf1f9d`, were 14 / 47 /
7 / 5 / 50 / 21 / 7). A bare "Built" counts as Built (matches Pro); a "Built with deviations (...)" qualifier counts
as Built with deviations.

| Status | Rows |
|---|---|
| Built (matches Pro) | 18 |
| Built with deviations | 95 |
| Partial | 1 |
| Locked/stub in fork | 2 |
| Missing | 5 |
| Not built (owner decision or feature flags excluded) | 2 |
| OSS-equivalent | 20 |
| Removed upstream | 1 |
| Not applicable | 7 |
| **Total** | **151** |

Built in some form (the first three rows): 114 of 151 (75%). Locked or missing: 7 (5%), all of them deliberate (PSIRT,
Tier Advisor, Reachability Probe, In-App Walkthroughs, Risk Acceptances 2.0, Package Analysis) except the global
dedup flags, which wait on an owner decision.

### 2.2 By area

| Area | Built (matches Pro) | Built with deviations | Partial | Locked/stub | Missing | Not built (decision) | OSS-equivalent | Removed upstream | Not applicable | Total |
|---|---|---|---|---|---|---|---|---|---|---|
| Overview | 7 | 7 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 15 |
| Sensei + AI | 0 | 10 | 0 | 1 | 0 | 0 | 0 | 0 | 2 | 13 |
| Agent Shield | 0 | 5 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 6 |
| Connect | 0 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 10 |
| Act | 3 | 10 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 15 |
| Explore | 3 | 13 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 21 |
| Settings | 1 | 22 | 0 | 0 | 1 | 1 | 9 | 1 | 3 | 38 |
| Off-nav, cross-cutting, flags | 4 | 18 | 0 | 0 | 4 | 1 | 5 | 0 | 1 | 33 |

---

## 3. Accuracy issues

These are places where the specs, PROGRESS.md, the IG table or the fork nav disagree with what the 3.5.101 demo now
shows, or with the code on `dev`.

**New or moved nav sections and items**

1. **AGENT SHIELD is a new sidebar section.** It holds Overview, AI Inventory, Agent Targets, Prompt Activity, AI
   Guardrails and AI Governance Policies, and appears when `agent_shield` is on. **Done (7.3):** the registry has
   the `agent_shield` section between SENSEI + AI and CONNECT, shown to anyone who can see one of its items (no
   setting, Q18); AI Inventory, Prompt Activity and AI Guardrails moved into it (old keys aliased through
   `navigation.MOVED_KEYS`), AI Governance Policies was a locked placeholder until 7.4 (now the page), and Pro's Agent Catalog is not
   built.
2. **ACT › Triage Engine** now has five children: Rules, Runs, Deliveries, Webhook Receivers and Classic Rules. The fork has
   Rules, Runs, Deliveries and a fork-only Export OpenVEX (nav:228-237).
3. **ACT** has Targeted Risk Analyses, PCI Scan Evidence and CRA Article 14 Reports after Risk Acceptances, as
   platform-settings.md:748 says. But Pro's router gates CRA Article 14 Reports on `remediation_center`, not on the
   Regulatory Profile flag the spec names, and it puts no route-level flag on Targeted Risk Analyses or PCI Scan
   Evidence.
4. **EXPLORE › Attack Surface:** Pro labels the item "Images", and the fork says "Container Images" (nav:274). Pro has a
   separate **Asset Discovery** leaf (`/ui/device/unmanaged`, `device_discovery`) for EDR-seen devices. The fork
   uses "asset discovery" only as a search keyword on Domains, IPs and Certificates (nav:280-284). The two are
   different features (`device_discovery` and `asset_discovery`).
5. **EXPLORE › Archived** (`/ui/archived`, `hierarchy_archive`) is a new top-level item. The PROG:141 row ("no change
   needed") covered upstream's `archived_at` query semantics, not this page.
6. **SETTINGS** now has a top-level **Feature Flags**, a System › **Email**, a **UI Defaults** group (Form Configuration,
   Sidebar Presets, Defaults), Users & Permissions › **Groups, Unowned Content, Roles, Service Users**, Finding
   Workflow › **Dedupe Pools, Matching Configuration, Reachability Probe, Framework Presets, Mitigation Policies**,
   Configuration › **Custom Fields, Platforms, Lifecycles, Origins**, Operations › **Scan Cadence, Ingestion Health**, and
   License & Support › **License Manager, Version Manager**. Pro's Configuration group no longer lists Jira, GitHub or
   Program Insights Estimates, and Notifications has no Webhooks item. The fork keeps all four (nav:367-391).
7. **OVERVIEW › Reporting** has **Schedules** (`/ui/reporting/schedules/all`). Pro also has **Calendar Feeds &
   Exports** (`/ui/calendar-exports`). No spec covers the calendar feeds.

**Specs that are out of date**

8. **platform-settings.md:614 "Layout Defaults"** describes a two-tile UI Defaults group and the
   `/ui/settings/layout-defaults` page. On the demo that route redirects to **`/ui/settings/defaults`**, which has
   two tabs: Instance Defaults (Restrict Layout Customization, Instance Landing Page, default Dashboard, Page Layouts,
   Sidebar Presets, Table Views) and **Default Profiles**, ranked per group and per user (`/ui/settings/default-profiles` →
   `?tab=profiles`). The group has three items.
9. **platform-settings.md:315 Feature Flags** says "the page was not captured" and lists 11 flags with a fork
   counterpart. The demo shows **67 flags in 7 areas**: Findings and Triage 13, Assets and Locations 14, Compliance
   and Regulatory 11, Connectors and Ingestion 6, AI and MCP 8, Interface and Workspace 8, System and Support 7.
   65 are on, and the two off are `inbound_webhooks` and `supply_chain_package_analysis`. The page also has badges
   (NEW, BETA, Experimental, Potential Data Loss, Cannot Be Disabled, Removes a Safeguard When Off) and two embedded
   panels: Custom Fields "Convert Existing Metadata" and Locations "Data Migrations".
10. **platform-settings.md:403 Email, :460 Scan Cadence, :811 Form Configuration** also say "the page was not
    captured". They now are (part B screenshots). Email shows an editable form with Submit and Test Connection on a
    cloud demo, which contradicts "Pro shows the page only on on-premise instances".
11. **remediation-explorer.md, Deliberately not planned**, says Cloud Resources and AI Inventory are "not feasible" and
    should be LOCKED nav items, and that "New Dependency" is not feasible. All of them are built and available
    (PROG:58, PROG:60; nav:267-278).
12. **prioritization.md, Deliberately not planned**, says AI Governance Policies is "not feasible: OSS has no inventory".
    An AI Inventory now exists for AI packages (PROG:60), and Pro groups the page under Agent Shield. The rationale
    should be restated: there is still no evaluator for six of the seven component kinds. **Done (7.4):** the entry
    now says it is built for AI packages, with the other kinds unavailable.
13. **ai-sensei.md, Deliberately not planned**, files "Hierarchy and Tier Advisor" as separate features with disabled
    buttons. Hierarchy Suggestions has since been built (PROG:55), and the demo has a live **Tier Advisor** page
    (`/ui/advisor/tier`).
14. **rules-engine.md, Deliberately not planned**, says SNS needs "a messaging connector type OSS lacks". Pro now has
    Messaging Connectors (`downstream_messaging`), with SNS in the Downstream catalog. The fork lists SNS as not available
    (`dojo/pro/connectors/downstream.py:71`). **Done (9.4):** Amazon SNS is a messaging integrator and `notify.sns` is built
    (connectors-import.md "Amazon SNS messaging connector and `notify.sns` (P9 9.4)").
15. **ai-sensei.md:35 AI Model Settings** gives Pro's route as the fork's. Pro serves it at `/ui/ai/sensei/model-settings`, and
    Sensei Connections at `/ui/ai/sensei/connections` (the fork uses `ai/model-settings` and `ai/sensei/setup`).
16. **Ask Sensei and Assistant Gallery** (`/ui/sensei/ask*`, `assistant`) return 404 on 3.5.101. The spec's "Ask
    Sensei rule node" (ai-sensei.md:1199) is unaffected, but no spec should plan the standalone assistant page.

**Tracking documents**

17. **IG owner-decisions table:** SSO core (IG:220) and the MCP endpoint at /mcp (IG:225) have blank answer cells, though both
    are built (PROG:47; connectors/ui/urls.py:56-62). Appearance (IG:198) is blank though PROG:169 records the palette
    decision. **Done:** IG:220 and IG:225 are answered ("Confirmed 2026-11-18 as built", "Approved 2026-11-18 as
    built"), and IG:198 records the Legacy-palette decision; Neutral Tint still has no answer (audit 2026-12-14).
18. **Branch state:** the fork inventory used for this map was taken at `36aa927d4` and says Migrate Endpoints is not in
    the nav. On `dev` at `19dbf1f9d` it is back, for superusers only (nav:287; PROG:61).
19. **Platforms, Lifecycles and Origins:** prioritization.md:672 correctly says the upstream pages exist and only nav items are
    missing. Its index still files this as "not started" P2 work, but it is a nav-only change.
20. **Groups and Roles:** upstream 3.5 has released the RBAC tables to Pro (`dojo/db_migrations/0268_release_authorization_to_pro.py`;
    the comments at `dojo/urls.py:113-142`). OSS has no group, member or role pages left. Groups, Roles, Unowned Content, Access
    Administration, View As and Global Owners therefore all wait on the one RBAC decision (IG:222).

---

## 4. Implementation plan

Sizes: **S** ≤ 1 day, **M** 2-4 days, **L** 1-2 weeks, **XL** more than 2 weeks, each including tests and the
verification gates in IMPLEMENTATION_GUIDE.md. Every item follows the fork rules: Pro side tables only, data the user
may not see never leaks, a metric the fork cannot compute is shown as unavailable rather than defaulted, and outbound
HTTP happens only in Celery through `dojo/utils_ssrf.py`. "Owner question" points to the numbered list in
`owner-questions.md`, which has the recommended answers.

Presentation rule for features with no honest data source: follow the Attack Surface precedent (IG:216). The page
is available and shows real fork data, or Pro's own empty state when there is none, and never invented data. A
feature that needs a component this fork cannot have (a vendor licence, a vendor-hosted service, a deployed probe)
stays **locked** in the nav.

### Phase list

| Phase | Theme | Items | Size of phase |
|---|---|---|---|
| P1 | Safeguards and nav parity | 1.1-1.5 | 5 × S |
| P2 | Platform foundations | 2.1-2.6 | M, S, L, M, M, M |
| P3 | Finding workflow | 3.1-3.9 | M, M, M, L, L, L, M, L, L |
| P4 | Identity and access | 4.1-4.6 | M, XL, M, M, L, M each |
| P5 | Workspace and UI defaults | 5.1-5.6 | L, M, L, L, M, M |
| P6 | Compliance pack | 6.1-6.8 | M, L, M, L, L, L, L, XL |
| P7 | AI, MCP and supply chain (7.1-7.7 done; 7.8 not built, Q5) | 7.1-7.8 | M ×3, L, M, M, S, L, XL |
| P8 | Assets and locations (complete: 8.1-8.6 built, 8.3-8.6 with deviations) | 8.1-8.6 | M, L, L, L, M, S |
| P9 | Connectors and import (decision-gated) | 9.1-9.5 | L, XL, S, M, M |
| — | Keep locked or not applicable | PSIRT, licence pages, Reachability Probe | — |

### P1: Safeguards and nav parity

All P1 items are small, need no new data, and are already settled by specs or fork rules. Status (audit 2026-12-14):
1.1-1.4 are done; 1.5 is partly done (the specs and IG were refreshed, but this map's §1, §2 and §5 stayed stale
until the 2026-12-14 audit corrections).

| # | Item | Scope | Size | Depends on | Risks | Reuse | Owner question |
|---|---|---|---|---|---|---|---|
| 1.1 | **Restrict Triage Engine emails to DefectDojo users** (`restrict_outbound_email`) | Validate `notify.email` recipients against active `Dojo_User.email` at save (`rules/nodes.py:169-172`) and again at delivery (`rules/egress.py:511-515`). Refuse others with Pro's wording. Add an instance setting to turn the check off (a Pro side table or `settings.dist.py` `Pro:` line), on by default. | S | — | Existing rules that use outside addresses start failing; list them in Diagnostics. | `PermanentError` path in `egress.py:581-596`; Deliveries page | Q16 |
| 1.2 | **Configuration › Platforms, Lifecycles, Origins** in the nav | 3 `NavItem`s after Environments, linking the OSS pages (`product_attributes/ui/urls.py:7-17`), plus a nav test | S | — | none | prioritization.md:672 build steps | — |
| 1.3 | **Command palette Locations tab** | Add `location` to `SEARCH_TYPES` (`shell/constants.py:28`), scoped through the attack-surface queries, and hidden while `locations_enabled()` is off | S | — | Query cost on large location tables; reuse the attack-surface statement timeout. | `dojo/pro/attack_surface/queries.py` | — |
| 1.4 | **Label parity**: "Container Images" → "Images" (nav:274) | One label and its test | S | — | none | — | Q20 |
| 1.5 | **Update the specs and IG** for §3 items 8-17 | Doc-only commit | S | — | none | — | — |

### P2: Platform foundations

Status (audit 2026-12-14): 2.1 dropped by owner decision (Q18, IG:195); 2.2 and 2.6 done; 2.3 and 2.4 done with
deviations (pages, evaluators and alerts; their REST APIs and dashboard widgets were added on 2026-12-14, PROGRESS
"Scan Cadence and Ingestion Health REST APIs and dashboard widgets"); 2.5 Report Schedules done, Schedule Exec Pack
still disabled (`dashboard.html:42`).

| # | Item | Scope | Size | Depends on | Risks | Reuse | Owner question |
|---|---|---|---|---|---|---|---|
| 2.1 | **Feature Flags page** | `shell/flags.py` registry using Pro's keys, titles and areas. Toggles store into a Pro side table (`pro_shell.FeatureFlagState`). Deployment flags are read-only (`V3_FEATURE_LOCATIONS`, relabel). Pro features with no counterpart are listed as "Unavailable on This Deployment". The Locations card links Migrate Endpoints. Add read-only `GET /api/v2/defectdojo_information/feature_flags/`. Gate the nav through `NavItem.visible`. | M | — | Turning a flag off must hide pages without deleting data, and both nav-conformance tests must stay green. | `nav:96-99` predicate pattern; settings hub | Q18 (IG:195) |
| 2.2 | **Email settings** | Page with a test email sent from Celery. Editable only if Q22 allows it; the password is encrypted and write-only. | S | — | SMTP credentials; deployment env must win. | `dojo_crypto_encrypt` | Q22 (IG:196) |
| 2.3 | **Scan Cadence** | New `pro_compliance` app: policies, per-asset status (overdue, never scanned, due, compliant) computed from `Test.created` per asset, an xlsx attestation and a dashboard widget. Nightly beat snapshot. | L | — | Data volume on large instances; use one aggregate per asset set. | dashboards catalog; Celery beat block | none (spec settled) |
| 2.4 | **Ingestion Health** | Per-source baseline over 30 days of `UpstreamOperation` results and rule schedules. Flag zero-finding streaks and allow acknowledgement with a reason. Computed in a Celery task and stored in a Pro side table; GET never writes (Pro's GET does). Settings › Operations nav item, and a link from Upstream. | M | — | Thin history on new instances: show "no baseline yet". | connectors models, diagnostics `record_event` | — |
| 2.5 | **Report Schedules and Schedule Exec Pack** | Schedule model, beat tick, `generate_report_task`, email delivery to DefectDojo users. Enable the disabled button (`dashboard.html:42`). | M | 1.1 (recipient rule) | Email volume. | reporting tasks | Q23 (IG:202) |
| 2.6 | **Calendar Feeds & Exports** | Per-user revocable iCal token, a login-exempt feed URL listing the engagements and tests the user may see. | M | — | Token leakage exposes schedules; use a hashed token and rotation. | OSS `engagement_ics` | Q12 |

### P3: Finding workflow

| # | Item | Scope | Size | Depends on | Risks | Reuse | Owner question |
|---|---|---|---|---|---|---|---|
| 3.1 | **Mitigation Policies** | prioritization.md:614 | M | — | Must not change OSS close semantics; go through `close_finding`. | — | — |
| 3.2 | **Risk-based SLA, Criticality to SLA, Vulnerability Response Policies** | prioritization.md:430; response-policy matrix (`vulnerability_response`) | M | — | Rewriting `sla_expiration_date` is an OSS-field write. | prioritization bands | IG:211 (decided 2026-11-18); Vulnerability Response Policies not built |
| 3.3 | **Keyboard Triage** | Pro page `/finding/triage/` that walks the user's authorized findings queue. j/k/]/n/Enter/Esc. Notes and status go through OSS helpers. A "Triage" button on the OSS findings lists through one `Pro:` include. | M | — | The OSS template touch point. | explorer table tools | Q17 |
| 3.4 | **Custom Fields** | prioritization.md:723. Built with deviations: PROGRESS "Custom Fields" (no flag, no DojoMeta conversion, cards for Findings, Assets and Engagements, API for all six record types). | L | — (owner decision: no feature flag) | List columns and filters wait for saved table views; rule nodes wait for the asset nodes. | — | IG:212 (decided 2026-11-19) |
| 3.5 | **Dedupe Pools** | prioritization.md:776. Built with deviations: PROGRESS "Dedupe Pools" (Same Tool pools through the `FINDING_DEDUPE_*` hooks, OSS behaviour unchanged without a pool, placement, Preview Impact, Apply Now, Reset External Links; superuser-only changes). | L | Asset Hierarchy (built) | OSS dedup hooks (the hooks call private OSS functions; `test_unpooled_matches_oss` catches an upstream rename). | — | IG:213 (decided 2026-11-19) |
| 3.6 | **Matching Configuration and the global dedup flags** | prioritization.md:846; the three `global_*_dedup` flags. Built with deviations: PROGRESS "Matching Configuration" (DB-driven Same Tool hash fields through `FINDING_COMPUTE_HASH_METHOD`, OSS hashes byte-identical without an override, Review Impact, bounded resumable single-flight rehash; algorithm, Cross Tool, Reimport, Grouping and the global algorithms not built, needing owner decisions). | L | 3.5 | Rehash progress on big tables; Celery batches (20 x 500 per task run, resumable). | — | IG:214 (decided 2026-11-19) |
| 3.7 | **Archive** | Archive and unarchive services writing upstream's `archived_at`/`archive_batch`. An Archived page. Pro pages hide archived rows; OSS lists stay unchanged. Built: PROGRESS "Archive". | M | — | Two list behaviours (Pro pages hide, OSS lists show) until upstream defines one. | hierarchy bulk actions | Q8 |
| 3.8 | **Inline Editing** on finding and asset views | Pro JS enhancement of OSS view pages through a `Pro:` include. PATCH through `/api/v2/findings/` with permission checks. Offer reload on conflict. | L | — | The OSS template touch point; optimistic locking. | `DDPro` fetch with CSRF | Q17 |
| 3.9 | **Webhook Receivers and Inbound Webhooks, plus the remaining rule stubs** | rules-engine.md:620 (receivers, `trigger.webhook`, `lookup.finding`); `trigger.scan_absence` after 2.3; `trigger.import_group`; `report.generate` after 2.5; asset nodes (rules-engine.md:905). Built: PROGRESS "Webhook Receivers, On an Inbound Webhook, Find Findings by a Value", "On a Missing Scan trigger", "Generate a Report egress", "When a Group of Scans Has Landed trigger". Asset nodes and On Asset Event not built (their owner decision is open). | L | 2.3, 2.5 | A public URL: rate limits and payload caps. | rules engine runner | Q24 (IG:206), IG:208 |

### P4: Identity and access

| # | Item | Scope | Size | Depends on | Risks | Reuse | Owner question |
|---|---|---|---|---|---|---|---|
| 4.1 | **Service Users** | Pro side table that marks a `Dojo_User` as a service user (no email, unusable password) with one hashed token, shown once. A Pro DRF authentication class (one `Pro:` line in `REST_FRAMEWORK`). Authorization stays OSS `authorized_users`. UI login is refused. Built with deviations: PROGRESS "Service Users" (ddsu_ token hashed and shown once, rate-limited failures, every sign-in refused, superuser-only pages and API; no Group Automation, global roles or OAuth exchange). | M | — | A token-auth bypass if done wrong; mirror the MFA token view's tests. | identity MFA token view (`dojo/urls.py:231`) | Q6 |
| 4.2 | **RBAC: Roles and Groups pages** (decided 2026-11-20; build plan `guide/rbac.md`; R1a core built 2026-11-20, off by default: PROGRESS "RBAC core, R1a"; R1b start-up, switch-over and mirror built 2026-11-20: PROGRESS "RBAC start-up, switch-over and mirror, R1b"; R2 Roles page and Roles API built 2026-11-20: PROGRESS "RBAC Roles page and Roles API, R2"; R3a membership and group services and APIs built 2026-11-20: PROGRESS "RBAC membership and group services and APIs, R3a"; R3b Groups pages and member cards built 2026-11-20: PROGRESS "RBAC Groups pages and member cards, R3b"; R4 identity integrations built 2026-11-20: PROGRESS "RBAC identity integrations, R4" (SSO/SAML/LDAP group mapping, default group of new users, SCIM Groups, per-group Default Profiles, Specific Groups and Transfer for page layouts and table views); R5a and R5b built: PROGRESS "RBAC Unowned Content and Access Administration group parts, R5a", "RBAC View As User, R5b") | identity.md:658 | XL | decided; R1a, R1b, R2, R3a, R3b and R4 built | Changes permission semantics everywhere. | released `managed=False` RBAC tables | Q7 (IG:222) |
| 4.3 | **Unowned Content and Group Ownership** | Transfer ownerless rules, report templates, blocks, themes and schedules to a group or the instance. Built with deviations in RBAC slice R5a: PROGRESS "RBAC Unowned Content and Access Administration group parts, R5a" | M | 4.2 | — | reporting and rules owner fields | Q7 |
| 4.4 | **Access Administration** | Effective access per user (Access tab, Permission Audit), computed from OSS authorization. Read-only version built with deviations: PROGRESS "Access Administration" (own page for every user, anyone's for superusers and auth.view_user holders, 404 otherwise; rows limited to the viewer's access; Permission Audit with CSV export; roles, global roles and groups unavailable). Group parts (Role, Via Group, Global Roles, Groups, Add To / Remove From) built in RBAC mode by R5a. | M | none for a read-only version; 4.2 for groups | Must never reveal assets beyond the viewer's own access. | `get_authorized_products` | Q7 |
| 4.5 | **View As User** | Read-only impersonation capped at 1 hour, audited, superuser only. Built with deviations in RBAC slice R5b: PROGRESS "RBAC View As User, R5b" (RBAC mode only; started from the OSS user page, owner decision 2026-12-02; writes refused by the request middleware, a SQL write guard and a Celery publish guard rather than `read_only.py`, whose ProTask skip covers read-only mode, not one session) | L | 4.4 | High risk: every write path must refuse. | `dojo/pro/read_only.py` | Q7 |
| 4.6 | **SAML, LDAP, SCIM providers** (SAML built 2026-11-20, part 1: PROGRESS "SAML 2.0 sign-in provider"; LDAP built 2026-11-20, part 2: PROGRESS "LDAP sign-in provider, BETA"; SCIM built 2026-11-20, part 3, Users only; Groups built with RBAC R4, RBAC mode only: PROGRESS "SCIM 2.0 provisioning, BETA") | identity.md:595, :759, :797 | M each | — | New dependencies and system libraries. | providers registry | IG:221, :223, :224 |

### P5: Workspace and UI defaults

| # | Item | Scope | Size | Depends on | Risks | Reuse | Owner question |
|---|---|---|---|---|---|---|---|
| 5.1 | **Defaults and Default Profiles** (absorbs Layout Defaults) | Instance Defaults (restrict customization, landing page, default dashboard, page layouts, sidebar presets, table views) and ranked profiles per group or user. Built 2026-11-20 with deviations: PROGRESS "Defaults and Default Profiles, Default Landing Page" (per-user profiles only, group profiles shown unavailable until 4.2, built with RBAC R4 in RBAC mode: PROGRESS "RBAC identity integrations, R4"; page layouts shown unavailable until 5.5 part 2; table view defaults per table added by 5.5; restriction enforced on the server, never for superusers). | L | 4.2 for group profiles (user profiles can come first) | — | dashboards shared defaults | IG:197 (decided 2026-11-20) |
| 5.2 | **Default Landing Page** | Per-user and instance landing, `/landing` redirect. Built 2026-11-20 with 5.1: PROGRESS "Defaults and Default Profiles, Default Landing Page" (a nav key resolved through the viewer's own nav; `/` still renders Home, only the first visit after sign-in without a `next` is forwarded). | M | 5.1 | Must keep `/` working for kiosks. | command_center | — |
| 5.3 | **Sidebar Presets** | Named sets of hidden nav keys, shared or personal; Profile picker. Built with deviations: PROGRESS "Sidebar Presets" (personal for anyone, shared for superusers, hiding after permission filtering, hidden pins kept; picker on the presets page, not the OSS profile; instance default and profiles left to 5.1). | L | — | Hidden must never mean granted, so nav conformance is unaffected. | shell prefs | — |
| 5.4 | **Form Configuration** | platform-settings.md:811. Built 2026-11-20 with deviations: PROGRESS "Form Configuration" (one configuration per form, allow-listed fields, Always Required computed, Disabled removes the field, API unaffected; custom fields, in-place editors and per-group configurations shown unavailable). | L | — | Wrapping OSS form classes. | — | IG:200 (decided 2026-11-20) |
| 5.5 | **Customizable Page Layouts** and **Saved table views** | analytics.md:805 and remediation-explorer.md:738 for table views; page layouts for the finding view. Saved table views built 2026-11-20 with deviations: PROGRESS "Saved table views" (seven tables: Vulnerability Explorer, Root Causes, Needs Attention, All Tests, All Risk Acceptances, Action Queue, Campaign actions; shared views by superusers and the configuration permission, re-checked per viewer; instance/profile/user defaults). Page layouts (part 2) built 2026-11-20 with deviations for the Finding page: PROGRESS "Customizable Page Layouts" (cards the page already renders, arranged in Pro's JSON shape; personal and shared layouts; per-browser choice plus Set as My Default; instance and profile defaults; Specific Groups and Transfer wait for RBAC, built with RBAC R4 for layouts and table views in RBAC mode: PROGRESS "RBAC identity integrations, R4"; the other five object pages follow). Part 3 built 2026-11-20: the same engine on Organization, Asset, Engagement, Test and Risk Acceptance, all six selectable on Instance Defaults and Default Profiles (PROGRESS "Customizable Page Layouts, other object pages"). | M (views) + L (layouts) | 5.1 | — | — | IG:218 (decided 2026-11-20) |
| 5.6 | **What's New panel** and **Appearance colours** | Bundled release notes JSON per fork release; colour editor (platform-settings.md:662). Built with deviations: PROGRESS "What's New panel" (bundled notes, seen state in the shell prefs, no Deprecations tab) and "Appearance instance colours" (no Legacy preset, no Neutral Palette, colours from the rail include). | M | — | — | design tokens in `components/tailwind.css` | Q25, IG:198 |

### P6: Compliance pack (new app `pro_compliance`, shared with Scan Cadence)

P6 is complete: 6.1-6.8 are all built, each with the deviations its PROGRESS row lists.

| # | Item | Scope | Size | Depends on | Risks | Reuse | Owner question |
|---|---|---|---|---|---|---|---|
| 6.1 | **Regulatory Profile** (built 2026-11-21 with deviations: PROGRESS "Regulatory Profile") | Per-asset side table (critical function, CRA class, support period, security contact, disclosure URL); an asset view tab | M | 2.3 | — | — | Q3 |
| 6.2 | **CRA Article 14 Reports** (built 2026-11-21 with deviations: PROGRESS "CRA Article 14 Reports") | Statutory deadline tracking, early-warning suggestions from KEV on CRA-scope assets | L | 6.1 | Legal wording: author from Regulation (EU) 2024/2847, never copy Pro text. | prioritization KEV | Q3 |
| 6.3 | **Framework Presets** (Cyber Essentials, Essential Eight; built 2026-11-22 with deviations: PROGRESS "Framework Presets") | Preview, apply, revert, drift of SLA configs and cadence policies | M | 2.3, 3.2 | Writes OSS SLA configurations; keep a revert log. | — | Q3 |
| 6.4 | **PCI DSS scope, Targeted Risk Analyses, PCI Scan Evidence** (built 2026-11-22 with deviations: PROGRESS "PCI DSS scope, Targeted Risk Analyses, PCI Scan Evidence") | CDE scope on assets, 6.3.3 patch clock, TRA records, quarterly evidence | L | 6.1, 2.3 | Never claims compliance; records the entity's own determinations only. | — | Q3 |
| 6.5 | **EU Evidence Packs** (CRA, DORA) — built with deviations (PROGRESS "EU Evidence Packs (CRA, DORA)") | Catalogs authored from public regulation text, assessor overrides, dated pack | L | 6.1, 6.2 | Catalog authoring effort and licensing (no copying of Pro catalogs). | reporting themes | Q3 |
| 6.6 | **Certification Control Catalogs** (ISO 27001 Annex A, SOC 2, NIS2) — built with deviations (PROGRESS "Certification Control Catalogs (ISO 27001, SOC 2, NIS2)") | Shared-evidence view | L | 6.5 | ISO 27001 control text is copyrighted: use control IDs and our own summaries. | — | Q3 |
| 6.7 | **FDA Cyber Device Pack** (524B) — built with deviations (PROGRESS "FDA Cyber Device Pack (FD&C Act section 524B)"; 7.8 not built, so the inventory comes from findings and Dependency records) | Evidence pack with component inventory and SBOM export | L | 6.5, 7.8 | — | dependencies | Q3 |
| 6.8 | **Federal Compliance** (FedRAMP POA&M, ConMon Excel and OSCAL, CMMC L2) — part A (FedRAMP POA&M, ConMon workbook, OSCAL POA&M) built with deviations (PROGRESS "Federal Compliance part A: FedRAMP POA&M, ConMon workbook, OSCAL POA&M"); part B (CMMC L2 / NIST SP 800-171 Rev. 2 catalog with estimated score, NIST SP 800-53 coverage, POA&M Controls column) built with deviations (PROGRESS "Federal Compliance part B: CMMC Level 2 (NIST SP 800-171 Rev. 2) and NIST SP 800-53 coverage") | — | XL | 6.5 | Official template formats. | — | Q3 |

### P7: AI, MCP and supply chain

| # | Item | Scope | Size | Depends on | Risks | Reuse | Owner question |
|---|---|---|---|---|---|---|---|
| 7.1 | **MCP toolsets: Asset Hierarchy, Reporting, Dashboards** | Three toolsets, each switchable on the MCP Service page. Read tools first, then writes behind the same permission checks as the UI. **Done with deviations** (d1b237430; ai-sensei.md "MCP toolsets"): 12 read and 5 write tools in `connectors/mcp_toolsets.py`, superuser switches per toolset (tools, write tools; all off by default, Q18: no feature flags). Writes need the new `mcp:write` scope, which REST API tokens hold and MCP OAuth tokens never get; each write call is audited as a diagnostics event. Asset creation, suggestion apply, widget edits and report template/schedule changes are not built (no UI service to reuse unchanged). | M each | 2.1 (flags) | Write tools widen the attack surface; reuse OAuth scopes. | `connectors/mcp.py` `Tool` table; hierarchy, reporting and dashboards services | Q21 |
| 7.2 | **AI Guardrails and Prompt Activity** | Hook endpoint under `/api/v2/ai_guardrails/claude_code/hook/` (token auth, already allowed on `/api/v2`). Policy engine (regex, secret patterns, shell blocklist; Block, Warn, Log). Activity ledger with retention. **Done with deviations** (427c4c01c, ecf22439e; ai-sensei.md "AI Guardrails and Prompt Activity (P7 7.2)"): app `pro_ai_guardrails`; Claude Code http-hook output per https://code.claude.com/docs/en/hooks (read 2026-11-23); keyed hash and redacted 500-character excerpt of matched events only, 30-day beat purge; read-only mode decides and writes nothing (one `Pro:` READ_ONLY_MODE_EXEMPT_URLS line). Pro's collectors, Monitor/Enforce mode, Redact and Ask are not built. | L | — | Prompt contents are sensitive: store a hash and a redacted excerpt. Latency budget, since the hook is in the developer's loop. | rules condition evaluator; diagnostics purge pattern | Q1 |
| 7.3 | **Agent Shield section and overview** | New nav section (Overview, AI Inventory moved from Attack Surface, Agent Targets, Prompt Activity, AI Guardrails, AI Governance Policies), shown when the `agent_shield` flag is on. **Done with deviations** (6c768fb1a; ai-sensei.md "Agent Shield section, Overview and Agent Targets (P7 7.3, 7.5)"): no setting, the section shows to anyone who can see one of its items; moved keys aliased; Overview figures from the ledger (superusers) and the viewer's AI Inventory, the rest Not Available; Agent Catalog not built | M | 7.2, 2.1 | — | — | Q2 |
| 7.4 | **AI Governance Policies** | Allow/deny rules over AI Inventory components. "Unauthorized" components raise findings through the OSS importer path. **Done with deviations** (1c37d87f3, 010bf771a; ai-sensei.md "AI Governance Policies (P7 7.4)"): AI packages only, `pkg:generic` Package URLs, scope precedence, findings via import_scan / reimport_scan per asset, nightly and on-save evaluation; owner, Starter policies and a policy API not built | M | 7.3 | Only the AI Package kind has data, so the other kinds show unavailable. | `attack_surface/ai.py` | Q2 |
| 7.5 | **Agent Targets** | Pro's empty state, no invented targets. **Done** (6c768fb1a): `/agent-shield/agent-targets`, empty state only, linked from the Sensei hub's AI Agents card | S | 7.3 | — | — | Q28 |
| 7.6 | **Supply Chain Security** | Nightly OSSF malicious-packages sync (Celery and `utils_ssrf`). Critical findings for matching components. Licence policy. Allow/warn/block REST endpoint. **Done with deviations** (aa5eb3843; ai-sensei.md "Supply Chain Security (P7 7.6)"): app `pro_supply_chain`; OSV's per-ecosystem `all.zip` (MAL- records, Apache-2.0) with conditional fetch and size/time caps; match on ecosystem (scan type, manifest file or Dependency record), normalized name and OSV version ranges, never on name alone; Critical findings via import_scan / reimport_scan per asset matched on unique_id_from_tool; licence policies (licence findings unavailable: no component licence is stored); `POST /api/v2/supply_chain_evaluate/` from local tables only. Package Analysis, alert policies, mirror/air-gapped load not built | L | — | Feed size; false positives on name collisions (match ecosystem and version). | Dependencies side tables; enrichment sync pattern | Q4 |
| 7.7 | **Component Support Metadata from SBOMs** | Read supplier and end-of-support data from CycloneDX/SPDX imports through the post-import hook; carry it into an SBOM export. **Done with deviations** (e1a17c300; remediation-explorer.md "Component Support Metadata from SBOMs (P7 7.7)"): one `Pro:` importer line keeps the report (10 MB) for the post-import hook; CycloneDX 1.4-1.6 JSON/XML and SPDX 2.3 JSON/tag-value supplier, author, support level and end of support on the Dependency records, manual > SBOM > none per field with source and time shown; FDA CycloneDX export adds `authors` and `defectdojo:metadata_source`. Licences (7.6 Q4) and SPDX annotations not read | M | — | — | `pro_dependency_support`; hooks | — |
| 7.8 | **Package Analysis** | Static inspection of npm and PyPI versions | XL | 7.6, Sensei | Sends package names to public registries; heavy compute. | — | Q5 |

### P8: Assets and locations

P8 is complete: 8.1-8.6 are all built, each with the deviations its PROGRESS row lists.

| # | Item | Scope | Size | Depends on | Risks | Reuse | Owner question |
|---|---|---|---|---|---|---|---|
| 8.1 | **Asset Identity** (aliases) | Side table of identities per asset; asset view card | M | — | — | hierarchy asset detail | Q13 |
| 8.2 | **Imports Follow Renames and Moves** | Resolve imports through 8.1 aliases | L | 8.1 | OSS importer touch point (one `Pro:` call). | `hooks.py` | Q13 |
| 8.3 | **Location Map** (built with deviations, 139e1b861) | Asset locations canvas | L | — | Large assets; cap nodes and aggregate by type: 10 groups per region, overflow summary node, Load pages of at most 100. | `hierarchy.js` canvas classes, new `location-map.js` | — |
| 8.4 | **Deeper Hierarchy Cleanup** (built with deviations) | Implement the 13 NotBuilt suggestion and health routes (hierarchy/ui/urls.py). **Done with deviations** (remediation-explorer.md "Deeper Hierarchy Cleanup (P8 8.4)"): 8 built (h9 Possible Duplicates by shared active-finding hash codes with pair view, not copies and restore; group and row name checks; labels, precision and shadow mode for superusers), 5 still 404 with the reason (placement, discovery, prevention, organize, telemetry); migration `pro_hierarchy.0007_hierarchy_cleanup` | L | — | Several need data the fork lacks (telemetry, discovery): keep those 404 with their reason. | hierarchy suggestions engine | — |
| 8.5 | **Connector Location Inventory** (built with deviations) | Feed Cloud Resources from more connectors (Wiz, GitHub, GitLab). **Done with deviations** (connectors-import.md "Connector Location Inventory (P8 8.5)"): Wiz records the provider resource IDs of its open Issues' and Vulnerability Findings' resources (no new scope); GitHub and GitLab record nothing (Pro records no locations for repositories); migration `pro_connectors.0011_connector_locations` | M per connector | — | Wiz's inventory of resources without findings needs a resource-read scope: left out. | Cloud Resources page | — |
| 8.6 | **Asset Discovery (devices)** (built with deviations) | Page with Pro's empty state until an EDR asset connector exists. **Done** (remediation-explorer.md "Asset Discovery: unmanaged devices (P8 8.6)"): `device/unmanaged`, Pro's columns and empty state, no tiles or filters | S (page) | an EDR connector for data | none | attack_surface list frame | Q10 |

### P9: Connectors and import (gated on existing decisions)

| # | Item | Size | Owner question |
|---|---|---|---|
| 9.1 | Smart Upload and Unassigned Findings (connectors-import.md "Smart Upload and Unassigned Findings"). **Done with deviations** ("Built as"): uploads of Pro's eight infrastructure scan types or an active Universal Parser definition, routed per host to assets with explicit host assignments through the OSS importer (engagement "Smart Upload", one test per scan type; import permission and archive state re-checked per asset), the rest kept as `pro_ingest.UnassignedFinding` rows (never Finding rows) to assign or disregard; 30-day nightly purge; migration `pro_ingest.0002_smart_upload`. Not built: an API, saved views, Columns picker | L | IG:190 (retention decided 2026-11-29; endpoints-as-rules declined 2026-12-02) |
| 9.2 | Universal Parser (connectors-import.md "Universal Parser"). **Part 1 done with deviations** ("Built as"): new app `pro_ingest` (migration `0001_initial`), definitions for CSV, JSON and XML with revisions and identity-edit acknowledgment, inspect and preview that write nothing, import and reimport through the OSS importer with the parser passed in (unique_id_from_tool deduplication when mapped), Pro pages under `universal-parser/` and the Pro API `/api/v2/pro_universal_parsers/`; not on the OSS import pages or `/api/v2/import-scan/`. Remaining: Add Findings integration (with 9.1), Columns/density/saved views, tree select, Markdown preview, revisions endpoint | XL | IG:188 (decided 2026-11-29) |
| 9.3 | External Tools page (connectors-import.md "External Tools page"). **Done with deviations**: DefectDojo-maintained tools only (REST API import/export, GitHub Action, MCP Server) from a static registry; no versions or downloads; rail item "External Tools" after Smart Upload | S | IG:193 (decided 2026-11-29) |
| 9.4 | Messaging connectors beyond OSS channels: SNS, Opsgenie, PagerDuty, and the `notify.sns` node (connectors-import.md:2224). **Done with deviations** for SNS (connectors-import.md "Amazon SNS messaging connector and `notify.sns` (P9 9.4)"): access keys only (no role or instance credentials), Location is the Test Connection region, the node's topic is a plain Topic ARN field and it has a Subject; Opsgenie and PagerDuty stay not available (Q14: later, on demand) | M | Q14 |
| 9.5 | Ticket Routing via Jira, Jira push errors, Two-Way Sync (connectors-import.md:1860-1991). **Jira push errors done with deviations** (connectors-import.md "Jira push errors", "Built as"): two `Pro:` lines in `dojo/jira/helper.py` record OSS push failures in `pro_connectors.JiraPushError` (one row per target and error, with attempts; cleared when the push succeeds); Total Errors per Jira project key on Ticket Routing (the Downstream Jira tile shows the instance's total since 2026-12-08) and the errors page `connections/downstream/jira/<iid>/mapping/<key>/errors`, scoped to viewable findings; no retry (Pro has none); migration `pro_connectors.0012_jira_push_errors`. **Ticket Routing via Jira and the Two-Way Sync card: done with deviations** (owner decision 2026-12-02; connectors-import.md "Ticket Routing" and "Two-Way Sync card", "Built as"): `connections/downstream/jira/all` (one row per Jira instance and project key, the viewer's assets and engagements only, archived hidden, Total Errors) and `connections/downstream/jira/<iid>/mapping/<key>` (the assignments with their stored settings read-only, Edit links to the OSS asset and engagement edit pages); read-only over OSS `JIRA_Project`, no Pro Jira model, no migration; the Two-Way Sync card shows the OSS `enable_jira_web_hook` setting and links to System Settings (superusers) and the OSS Jira guide. Owner decisions 2026-12-08: the Downstream Jira tile shows summary counts linking to Ticket Routing instead of its inline mapping list; archived Jira projects hide their errors page and errors; keyless Jira projects stay unlisted | M | IG:189 (push errors 2026-11-29; Ticket Routing 2026-12-02, 2026-12-08), IG:207 (2026-12-02) |

### Keep locked, or not applicable

| Item | Presentation | Reason |
|---|---|---|
| PSIRT (10 pages, `mcp_psirt`) | locked, as now (nav:209-225) | A separately licensed Pro engine with outbound advisory feeds; locked on the demo too. Q15. |
| Reachability Probe and Asset Exposure | Reachability Probe locked; the Exposure card shown unavailable with its reason | It needs a deployed network probe. Showing exposure without one would be invented. Q9. Presented this way since 2026-12-14 (§1.7 row; PROGRESS audit 2026-12-14 (d)4). |
| License Manager, Version Manager, Support portal, airgapped | not shown | Vendor licensing and support services. |
| Ask Sensei and Assistant Gallery, Classic Rules, Offboarding export | not shown | Retired or legacy in Pro, or with no observable function. |
| Tier Advisor | disabled button, as now | Q11. |
| In-App Walkthroughs, Risk Acceptances 2.0 | not built (spec decision) | Q26, Q27. |

---

## 5. Recommended next 3 work items

The previous three (1.1 Restrict Triage Engine emails, 2.3 Scan Cadence, 2.4 Ingestion Health) are built (2.3 and 2.4
partly). Replaced by the 2026-12-14 audit with the top candidates that need no owner decision and no OSS edit:

1. **Finish Scan Cadence and Ingestion Health (2.3, 2.4; M each).** Done 2026-12-14: the `/api/v2/scan_cadence_*`
   and `/api/v2/ingestion_health/sources/` REST APIs (mounted outside the v2 router through `dojo/pro/api_routes.py`)
   and the Scan Cadence and Ingestion Health Status dashboard widgets (PROGRESS "Scan Cadence and Ingestion Health
   REST APIs and dashboard widgets").
2. **Schedule Exec Pack and the Reporting REST API (2.5; M, then L).** Report Schedules exist, and Q23 already settles
   email delivery, so the disabled button (`dashboard.html:42`) can be enabled on the schedule engine; then the
   Reporting API including `report_schedules/` (`reporting/api/urls.py` registers nothing).
3. **Universal Parser part 2 (9.2; L).** Add Findings integration (with Smart Upload), Columns/density/saved views,
   tree select, Markdown preview, and the revisions endpoint with diff. IG:188 is decided; no OSS touch.

---

## 6. Not verified

- **Visual parity.** No fork page was opened in a browser in this pass, so "Built (matches Pro)" rests on the
  code and PROGRESS having no recorded deviation. Most PROGRESS rows already say "Pro side-by-side not verified"
  (PROG:28-60).
- **Pro write paths.** No New, Edit, Save or Toggle dialog was opened on the demo, so field sets for Pro's create and
  edit forms (Report Schedules, Service Users, Guardrail policies, Framework Presets, Scan Cadence policies, Custom
  Fields, and others) are not captured.
- **Pro behaviour behind flags with no page.** The global dedup flags, Imports Follow Renames, Restrict Triage
  Engine Emails, Vulnerability Response Policies, Risk Acceptances 2.0 and Connector Location Inventory are described from flag
  text and docs only.
- **Purposes in the Part A capture.** Several one-line purposes there read as inferred rather than observed (for
  example Calendar Feeds & Exports and Agent Targets), and the AI Model Settings "LOCKED" state was not explained.
- **Pro API shapes.** Pro's UI calls `/api/vue/*`, which is not in the published OpenAPI schema, so no response
  contract was checked against the fork.
- **The fork's translations** of Pro pages, and the exact Pro locale list against OSS `LANGUAGES`.
- **The 131 unavailable connector catalog entries** were counted from `registry.py` and not compared one by one
  against the demo's catalog.
- **`work_assignment`, `reporting`, `ai_recommendations`, `tier_advisor`, `next_generation_priority`, `assistant`.**
  These keys come from the Part A capture's router reading. They are not among the 67 Feature Flags page entries, so
  they may be internal keys.
- **Behaviour under a one-asset user** of the pages this map calls built. This pass checked only that routes, nav
  items and gating code exist.

## Remaining work (audit 2026-12-14)

From a read-only audit of `dev` at `f482e54fc`. Sizes: **S** ≤ 1 day, **M** 2-4 days, **L** 1-2 weeks. "OSS" = needs
an OSS file touch; "owner" = needs an owner decision first. "Router" = a v2 router entry must pass OSS
`ApiEndpointMethods.test_is_defined` or be mounted outside the router.

**a. Not built by owner decision (no work planned)**

- Feature Flags page and per-feature flags (Q18; IG:195).
- Package Analysis, 7.8 (Q5).
- In-App Walkthroughs (Q26); Risk Acceptances 2.0 (Q27).
- PSIRT and `mcp_psirt` (Q15, kept locked); Tier Advisor (Q11, disabled button).
- Reachability Probe and Asset Exposure (Q9); kept locked, the Exposure card shown unavailable (built 2026-12-14).
- Opsgenie, PagerDuty (Q14, later on demand); a second (Pro) Jira receiver (IG:207); an SNS allowed-topic list (IG:228).
- Smart Upload endpoints/locations as routing rules (declined 2026-12-02); false-positive history across a pool (off, 2026-11-19).
- Universal Parser on the OSS import pages and `import-scan` (IG:188); Pro binaries on External Tools (IG:193).
- License Manager, Version Manager, Support portal, OSS Support page, Get Pro / Book a demo (IG:177-178); Vulners and the OSS API importers (IG:181).
- Agent Targets and unmanaged-device data (Q28, Q10: empty states by design); Legacy colour preset (IG:198).
- Classic Rules, Ask Sensei, Offboarding export (§4 "Keep locked, or not applicable").

**b. Not built and never planned (candidates)**

- ~~Scan Cadence REST API: M; router.~~ Built 2026-12-14 (off the router, `dojo/pro/api_routes.py`).
- ~~Scan Cadence dashboard widget: S-M.~~ Built 2026-12-14.
- ~~Ingestion Health REST API: M; router.~~ Built 2026-12-14 (read only, off the router).
- ~~Ingestion Health Status widget: S.~~ Built 2026-12-14.
- Reporting REST API incl. `report_schedules/`: L; router.
- Schedule Exec Pack (enable the button): M (Q23 covers delivery).
- Add to Report from a widget: S.
- Exec Brief / Ops Triage widgets: L.
- Platform Health layout: M.
- Generated report retention: S.
- Report variables, more report block models, reporting editors as dialogs, searchable object pickers, collaborative shared layouts: S-M each (code not checked).
- Failed imports in Diagnostics and on Command Center sources: S; possibly a hook (not verified).
- Rules Engine REST API: L; router.
- Accept Risk into an existing acceptance; Preview with planned tags; visual canvas: M each.
- Vulnerability aliases (Link as Alias / Unlink): M.
- Create Ticket through Jira from the Action Queue: M; maybe OSS (Jira helper).
- Explorer read-only REST API; Prioritization, enrichment and diagnostics REST APIs: M each; router.
- Exploit maturity; OSV vulnerability-alias feed; stale recalculation flag recovery: M each.
- Messaging Alerts; ticket template Test Render: M each.
- Usage Log failed imports and Show Errors: S-M.
- Usage Log bulk finding deletes: S; OSS (no upstream hook), owner.
- MCP core Engagement and Test tools: S-M.
- AI Governance owner, Starter policies, per-asset Re-evaluate, policy API: M.

**c. Partially built (what is missing)**

- Universal Parser (9.2): Add Findings integration, Columns/density/saved views, tree select, Markdown preview, revisions endpoint and diff, editing label/file type/records path: L.
- Scan Cadence (2.3): REST API and dashboard widget built 2026-12-14; nothing listed as missing.
- Ingestion Health (2.4): REST API and widget built 2026-12-14; own notification type, saved views: S-M.
- AI Inventory: 6 of 7 component kinds, AI-BOM export: L; owner (collectors, no data source).
- AI Guardrails: Monitor/Enforce container, collectors, Redact/Ask, non-Claude agents, group scope: L; owner (Q1 scope).
- Prompt Activity: daily chart, Agent/Host/Collector columns, Allowed events: M.
- Dashboards 2.0: Exec Pack, Add to Report, Platform Health: M-L.
- Report Schedules: REST API; Exec Pack: M.
- Rules Engine: asset nodes and On Asset Event (3 palette nodes), Rules API, Accept Risk into an existing acceptance: L; owner (IG:208 blank).
- Hierarchy Cleanup (8.4): placement, discovery, prevention, organize, telemetry routes (404): L; needs data the fork lacks.
- Matching Configuration: Cross Tool, Reimport, Grouping, global dedup algorithms: L; owner.
- Custom Fields: list columns and filters, form fields, rule nodes: M (DojoMeta conversion declined).
- Mitigation Policies: OSS list column and serializer field: S; OSS, owner (PROG:72).
- Archive: Archive buttons on the OSS organization and engagement pages: S; OSS, owner (PROG:76).
- PCI: 11.3.1.2, significant change, 11.4, scope inventory export, ASV uploads: M.
- Service Users: group automation, OAuth client-credentials: M; partly RBAC.
- Remediation Work by Team: the owning team of an action: M; owner (IG:217 blank).

**d. Known defects and open tidy-ups**

1. Resolved 2026-12-14: the OSS `ApiEndpointMethods.test_is_defined` passes. `pro_downstream_push`, and the two
   entries it masked (`pro_universal_parsers`, `service_users`), are served off `v2_api` at the same paths
   (`dojo/pro/api_routes.py`; PROGRESS audit 2026-12-14 (d)1).
2. Resolved 2026-12-14: the nginx build stage installs `openldap-dev` and `cyrus-sasl-dev` (`Pro:` line); `docker
   compose build nginx` built the python-ldap wheel and the image (PROGRESS audit 2026-12-14 (d)2).
3. Resolved 2026-12-14: SonarCloud's `api/components/search` documents no `qualifiers` (webservices list read
   2026-12-14), so SonarCloud Discover no longer sends it; self-hosted unchanged (PROGRESS audit 2026-12-14 (d)3).
   `connectors-import.md:1020` still describes the old behaviour (spec not edited).
4. Resolved 2026-12-14: Reachability Probe locked in Finding Workflow, asset Exposure card unavailable with its
   reason (PROGRESS audit 2026-12-14 (d)4).
5. Resolved 2026-12-14 (test-only): the Rules matrix uses the class's reference instant, the Sensei check names the
   model-supplied texts, and AN8's class clock is pinned mid-week (PROGRESS audit 2026-12-14 (d)5, Known flaky tests).
6. Connector check-then-act race between the running-sync check and a new sync: S-M.
7. RM6 (`FindingSerializer` `pro_priority` N+1) and `ProMultivaluedOrderingFilter`: OSS, owner (PROG:212-213).
8. Reachability fields on the OSS finding API: OSS, owner (PROG:35).
9. AI Governance in OSS `DEDUPLICATION_ALGORITHM_PER_PARSER`: OSS, owner (PROG:117).
10. Sensei approve-dialog branch allow-list: owner (PROG:42).
11. Four connectors never run against a live API (PROG:28-31); none of the five rebuilt connectors verified live
    (PROG:138).
12. Docs: stale PROGRESS notes on answered questions (PROG:104 View As, PROG:127 retention, PROG:131 owner question).

**Open owner questions (no recorded answer)**

- IG:186 GitLab security reports: build a fork-only GitLab findings connector?
- IG:187 Later connectors: which catalog entries next, in what order?
- IG:191 Connector Field Mappings: connector syncs only, or every import of the scan type?
- IG:192 Asynchronous Add Findings: where queued files are stored and for how long?
- IG:201 Manual triage attribution: accept the audit-trail definition of a manual closure?
- IG:203 Server-rendered PDF: add WeasyPrint and its system libraries to the image?
- IG:204 Drill breadcrumbs and risk-acceptance drills: one `Pro:` include in the OSS findings list?
- IG:208 Asset nodes and On Asset Event: which asset nodes and events to ship?
- IG:210 Risk and threat-intelligence settings: embed in OSS Edit Finding, or keep on the Pro page?
- IG:217 Team ownership and Work by Team: is a team a group, and how is an action's team derived?
- Appearance Neutral Tint / Neutral Palette card (IG:198; §1.7 Appearance row).
- Matching Configuration Cross Tool, Reimport, Grouping and the global dedup algorithms (cross-organization matching
  without a pool; §1.7, §1.8; PROG:83).
- Wiz cloud inventory (`cloudResources`) needs a new read scope (§1.8 Connector Location Inventory).
- Mitigation Policy column on OSS finding lists and serializer field (PROG:72); Archive includes on OSS
  `view_product_type.html` / `view_eng.html` (PROG:76).
- AI Governance dedupe registration (PROG:117); Reachability fields on the OSS finding API (PROG:35); RM6 and
  `ProMultivaluedOrderingFilter` (PROG:212-213); Sensei PR base-branch allow-list (PROG:42).
- Usage Log bulk-delete metering needs an OSS hook (`dojo/pro/governance/constants.py:87-88`; implied, no question recorded).

## Sources

- Pro capture, Part A (Overview, Sensei + AI, Agent Shield, Connect; flag areas AI and MCP, Connectors and
  Ingestion, Compliance and Regulatory): `/tmp/gemini-r4/pro-features/part-a.md`, screenshots in `a/`.
- Pro capture, Part B (Act, Explore, Settings, off-nav routes, cross-cutting UI; the other four flag areas):
  `/tmp/gemini-r4/pro-features/part-b.md`, screenshots in `b/`, router and flag dumps in `b-scripts/`.
- Fork inventory: `/tmp/gemini-r4/pro-features/fork-inventory.md` (taken at `36aa927d4`; every status was re-checked
  against `dev` `19dbf1f9d` for this map).
- Earlier research: `/tmp/gemini-r4/attack-surface.md`, `/tmp/gemini-r4/asset-hierarchy.md`,
  `/tmp/gemini-r4/asset-hierarchy-api.md`.


## Owner questions for the Pro feature map

Each question gets a recommended answer. Item numbers refer to the plan in `PRO-FEATURE-MAP.md` §4. Where a
question repeats an open row of the IG owner-decisions table, that row is named.

1. **AI Guardrails and Prompt Activity (7.2): what does the fork store from intercepted prompts and tool calls, and for how long?**
   Recommended: a hash, the matched policy, the decision and a secret-redacted excerpt of at most 500 characters,
   never the full prompt. Purge after 30 days by beat. The hook authenticates with the user's API token on
   `/api/v2/...`, so no login exemption is needed.
2. **Agent Shield section (7.3, 7.4): move AI Inventory out of Explore › Attack Surface into a new AGENT SHIELD section, as Pro does when `agent_shield` is on?**
   Recommended: yes, once the Overview and Guardrails exist. Until then, keep it under Attack Surface. Governance
   Policies covers only AI packages, and the other component kinds stay unavailable.
3. **Compliance pack (6.x; IG:199): start it, in what order, and how are catalogs written?**
   Recommended: start after Scan Cadence, in this order: Regulatory Profile → CRA Article 14 → Framework Presets →
   PCI → EU packs → certification catalogs → FDA → FedRAMP/CMMC. Write every catalog from public regulation text,
   with our own wording. Never copy Pro's catalogs or ISO control text.
4. **Supply Chain Security (7.6): approve a nightly OSSF malicious-packages download, and decide where its Critical findings live.**
   Recommended: yes, from a Celery task through `utils_ssrf`. Findings go through the OSS import path into one
   "Supply Chain Security" test per asset, under an engagement the task creates. Match on ecosystem, name and
   version.
5. **Package Analysis (7.8): it sends package names to npm and PyPI and needs Sensei. Build it?**
   Recommended: not now. Leave it unbuilt and listed as unavailable on the Feature Flags page (it is off on the
   demo too).
6. **Service Users (4.1): build them before RBAC, as a Pro side table and a Pro DRF auth class (one `Pro:` line in `REST_FRAMEWORK`)?**
   Recommended: yes. Access stays OSS `authorized_users`. UI sign-in is always refused. The token is hashed and shown once.
7. **RBAC (4.2-4.5; IG:222): rebuild Roles and Groups on the released RBAC tables, and what do Groups, Roles, Unowned Content, Access Administration and View As show meanwhile?**
   Recommended: treat RBAC as its own programme and decide it separately. Meanwhile, show those nav items as
   LOCKED rather than as pages: an empty Roles page would claim permissions that OSS 3.5 does not enforce. A read-only
   Access tab built on OSS authorization can ship before RBAC.
8. **Archive (3.7): may Pro write upstream's `archived_at`/`archive_batch` and hide archived rows on Pro pages?**
   Recommended: yes, and add the Archived page. OSS lists stay unchanged until upstream defines archive
   semantics. Archiving never deletes anything.
9. **Reachability Probe and Asset Exposure: the fork has no network probe.**
   Recommended: keep Reachability Probe LOCKED. Show the asset view's Exposure card as unavailable with its reason.
   Do not infer exposure from URLs.
10. **Asset Discovery (unmanaged devices, 8.6): there is no EDR connector to feed it.**
    Recommended: follow the Attack Surface precedent. Make the page available with Pro's empty state, and fill it once an
    EDR asset connector is built.
11. **Tier Advisor: build it as an LLM-backed advisor through AI Model Settings, or keep the disabled button?**
    Recommended: keep it disabled for now. If built later, show "Not configured" without an AI model, and label its
    output as AI suggestions.
12. **Calendar Feeds & Exports (2.6): approve a per-user, revocable iCal token and one login-exempt feed path?**
    Recommended: yes. Store the token hashed, with rotation. The feed lists only engagements and tests the user can see.
13. **Asset Identity and Imports Follow Renames (8.1, 8.2): approve one `Pro:` call in the importer's asset resolution?**
    Recommended: yes, a single marked call that consults aliases only when the `import_name_tolerance` flag is on.
14. **Messaging connectors (9.4): build SNS, Opsgenie and PagerDuty with credentials stored encrypted and write-only, sent from Celery?**
    Recommended: yes for SNS (it also enables the `notify.sns` node). Opsgenie and PagerDuty come later, on demand.
15. **PSIRT: keep it locked?**
    Recommended: yes. It is a separately licensed engine and is locked on the demo as well. Revisit only as its own programme.
16. **Restrict Triage Engine emails (1.1): on by default, and who may turn it off?**
    Recommended: on by default, as in Pro. Superusers can turn it off (on the Feature Flags page once it exists). Rules
    that are already saved with outside addresses fail with a clear Delivery error. They are not silently dropped.
17. **Keyboard Triage and Inline Editing (3.3, 3.8): approve `Pro:` includes in the OSS findings list and view templates?**
    Recommended: yes. Add one include each for the Triage button and the inline-edit script. The pages and writes stay
    in Pro code and go through OSS helpers and the API's permission checks.
18. **Feature Flags (2.1; IG:195): do Pro apps get their own flags?**
    Recommended: yes. Use Pro's keys and defaults for the features the fork has. List Pro flags the fork lacks as
    "Unavailable on This Deployment". Turning a flag off hides pages and keeps the data.
19. **Dependency and Container Image records per Organization (PROG:58-59): confirm this deviation from Pro's single global record?**
    Recommended: confirm it. It is what keeps one team's manual entries from changing another team's view.
20. **Nav label parity (1.4): rename "Container Images" to "Images", and keep the fork-only Jira, GitHub, Notification Webhooks and Estimates nav items?**
    Recommended: rename. Keep those four, because the fork has no other entry point to their OSS pages.
21. **MCP toolsets (7.1): read tools only, or Pro's write tools too (create or re-parent assets, change dashboards, generate reports)?**
    Recommended: ship read tools first. Add writes in a second step, behind the same permission checks as the UI, with a
    per-toolset switch on the MCP Service page.
22. **Email settings (2.2; IG:196): editable in the UI?**
    Recommended: yes, as the demo shows. Keep the password encrypted and write-only, let a deployment `DD_EMAIL_URL`
    override the stored values, and send the test email from Celery.
23. **Report Schedules (2.5; IG:202): email delivery, or generation only?**
    Recommended: email delivery, to DefectDojo users only (the same rule as Q16).
24. **Webhook Receivers (3.9; IG:206): approve a public token URL and its login exemption?**
    Recommended: yes. One `LOGIN_EXEMPT_URLS` line, an unguessable token per receiver, an optional HMAC check, and
    size and rate limits. Off by default (it is off on the demo).
25. **What's New panel (5.6): where does its content come from?**
    Recommended: a bundled JSON written per fork release, with no network fetch (the airgapped behaviour).
26. **In-App Walkthroughs: confirm they stay unbuilt?**
    Recommended: confirm (as in platform-settings.md, Deliberately not planned).
27. **Risk Acceptances 2.0 (proposed, under review, approved, assignees): confirm it stays unbuilt?**
    Recommended: confirm for now. If wanted later, build it as Pro side-table state over OSS `Risk_Acceptance`.
28. **Agent Targets (7.5): show the page with Pro's empty state, or leave it out?**
    Recommended: show it with the empty state inside the Agent Shield section. The fork has no agent integrations,
    so no targets are invented.

## Owner answers (2026-11-18)

The owner accepted every recommended answer above (questions 1-28) except question 18:

- **Q18 Feature Flags: excluded.** The fork builds no Feature Flags page and no per-feature flags (plan item 2.1 is dropped). Every recommended answer that relied on a Pro feature flag uses this replacement instead: the switch is a superuser-only setting on that feature's own settings page (or, where the feature has no settings page, on System Settings in the Pro shell), with the default the answer names. In particular:
  - Q16 (Restrict Triage Engine emails): on by default; a superuser turns it off on the Triage Engine settings.
  - Q13 (Imports Follow Renames): an `import_name_tolerance` superuser setting, off by default.
  - Q24 (Webhook Receivers): off until a superuser enables receivers on their settings page.
  - Q5 (Package Analysis): not built and not listed anywhere (there is no Feature Flags page to list it on).
  - Flags in the map with no page of their own are recorded as "Not built (feature flags excluded)" rather than planned.
- All other answers stand as written, including Q7 (RBAC is its own programme; Groups, Roles, Unowned Content, Access Administration and View As stay LOCKED meanwhile), Q15 (PSIRT stays locked), Q19 (Dependency and Container Image records per Organization, confirmed), Q26 and Q27 (walkthroughs and Risk Acceptances 2.0 stay unbuilt).

## Owner answers (2026-11-19)

- **Dedupe Pools across Organizations: keep Pro's behaviour.** A superuser may build a pool spanning Organizations, as the Pro demo allows. Accepted consequence: a finding in one Organization can be marked a duplicate of an original in another, and the OSS finding pages then show that original's asset name to users who cannot open it. This is a deliberate exception to the fork's hidden-data rule, limited to superuser-configured pools.
- **False-positive history across a pool: off.** `FINDING_FALSE_POSITIVE_HISTORY_SCOPE_METHOD` stays unset (the built `fp_history_scope` is not wired), so OSS's false-positive history and its query counts are unchanged.
- **Order of work:** Phase 4 (identity and access), then Phase 5 (workspace).

## Owner answers (2026-11-20)

Customizable Page Layouts (5.5 part 2), after a read-only capture of the Pro demo (six object pages: Organization,
Asset, Engagement, Test, Finding, Risk Acceptance; a "Page Layout" button with layout picker, New Layout, Manage
Layouts, Edit Layout on a 12-column grid; personal and shared layouts; per-page defaults on Instance Defaults and
Default Profiles):

- **Fidelity: arrange existing cards.** Users reorder, hide and resize the cards the OSS page already renders, with
  Pro's grid editor, picker, Manage Layouts and Defaults. The stored JSON keeps Pro's `layout`/`widgets` shape so
  real widgets can follow. Pro's widget composition (Field, Simple Table, Tabs, Data Table, Feed, Configure Widget)
  is a recorded deviation.
- **Scope: Finding page first**, then Organization, Asset, Engagement, Test and Risk Acceptance as follow-ups on the
  same engine.
- **OSS touches accepted:** one `Pro:` include line per page plus a `data-pro-card` attribute on each top-level
  panel (about 20 on `view_finding.html`). No OSS view, URL or model change.
- **Details as recommended:** sharing Only Me / Everyone (publish: superusers and the configuration permission);
  Specific Groups and Transfer shown unavailable until RBAC. Active layout kept per browser as Pro does, plus a
  server "Set as My Default". Editing Default makes a personal copy; New Layout offers Blank or Copy of Default.
  Instance default chosen on the Defaults page and, for superusers, from a shared layout's menu. Widgets with no
  fork feature (AI Verdict, Source Ratings, Security Controls, reachability provenance and call path, runs_in) are
  out of scope.

RBAC programme (4.2, then 4.3, 4.5 and the group parts of 4.4, 4.6, 5.1 and 5.5), answers to identity.md
"Owner decision":

- **Switch:** start-up setting `DD_PRO_RBAC_ENABLED`, read once at start-up. Unset means OSS authorization exactly.
  It is a deployment setting, not a feature flag (Q18 stands).
- **Wire-in:** runtime shadow at the end of `ready()`, replacing the authorization names in every loaded `dojo.*`
  module that bound them, only when enabled. No `Pro:` lines in `dojo/authorization/`.
- **Coexistence:** roles replace legacy. On switch-over each `authorized_users` entry becomes an explicit membership,
  after which roles are the only source of object access.
- **Custom roles:** allowed without a flag; created and edited by superusers and built-in global Owners. Built-in
  roles are read-only (clone only).
- **Order:** the RBAC programme first, then every remaining item in the plan.

RBAC switch-over (answers to the RBAC build plan, 2026-11-20):

- **Legacy access becomes Reader.** At switch-over each `authorized_users` entry on an asset or organization becomes a
  membership with the built-in **Reader** role. Accepted consequence: existing members lose write access until an
  administrator gives them a higher role.
- **Staff become global Maintainers** at switch-over; afterwards `is_staff` keeps only its configuration bypass.
- **`authorized_users` kept in sync one-way** from memberships while RBAC is on, so unsetting `DD_PRO_RBAC_ENABLED`
  falls back to matching access (under OSS semantics, where any listed user may edit).
- **Stale pre-0268 membership rows:** snapshot all, delete those `authorized_users` does not back, cap any kept row
  at Reader. Switch-over runs from the initializer after `migrate` and by hand through a management command, never in
  `ready()`; until it has run, only superusers have object access (fails closed).

## Owner answers (2026-11-29)

- **Universal Parser (P9 9.2, IG:188): Pro page and Pro API only.** Universal Parser scan types import only through the
  Pro Universal Parser page and its Pro API. They are not registered with the OSS parser factory, the OSS import pages
  or `/api/v2/import-scan/`, so there is no OSS touch beyond the `dojo.pro.ingest` line in `INSTALLED_APPS`. Smart
  Upload (9.1) depends on this and comes next.

- **Jira push errors (P9 9.5, IG:189): two `Pro:` lines approved.** Two marked `Pro:` lines in OSS `dojo/jira/helper.py`
  (the first lines of `log_jira_alert` and `log_jira_cannot_be_pushed_reason`) record failed Jira pushes for the Pro
  error view; OSS behaviour off that path is unchanged. The decision covers Jira push errors only: Ticket Routing via
  Jira (Pro's Jira connectors, mappings and assignments) and the Jira receiver / two-way sync (IG:207, "coexist with
  or retire OSS `jira_web_hook`") still have no decision and are not built. (Both decided 2026-12-02: see "Owner
  answers (2026-12-02)".)

- **Smart Upload and Unassigned Findings (P9 9.1, IG:190): unassigned findings are kept 30 days.** Unrouted findings
  are purged after 30 days by a nightly beat task in the single Pro `CELERY_BEAT_SCHEDULE.update` block (idempotent,
  bounded batches, skipped in read-only mode). The second IG:190 question, whether hosts an asset already has as
  endpoints or locations count as assignment rules, has no answer: only explicit host assignments route (the
  conservative option, as in Pro), and the question stays open.

- **External Tools page (P9 9.3, IG:193): DefectDojo-maintained tools only.** The page lists only clients and tools
  DefectDojo itself maintains and that are openly available, with no third-party community import clients, so the
  page never vouches for third-party code. Pro's binaries (Universal Importer, DefectDojo CLI) are proprietary Pro
  artifacts and are never shipped or linked. Each listed tool was checked against its public repository; the sources
  and dates are in connectors-import.md "External Tools page".

## Owner answers (2026-12-02)

- **Regulatory Profile card (P6 6.1): the `Pro:` line in the OSS asset page is approved.** The line in
  `dojo/templates/dojo/view_product_details.html`, `{% load pro_compliance %}{% regulatory_profile_card prod %}{# Pro:
  Regulatory Profile card #}`, stays (it has been on dev since 6.1). The card shows while Regulatory Profiles (or PCI
  DSS) is on and the viewer may see the asset; otherwise it renders nothing. The switch is read once per request,
  shared with the shell's nav, so with the switch off the line adds no query to the OSS page.

- **View As (P4 4.5, R5b): the button moves to the OSS user page.** One `Pro:` line in
  `dojo/templates/dojo/view_user.html` (the Actions menu, after Reset MFA) includes
  `pro/rbac/_view_as_menu_item.html`: a CSRF-protected POST to the existing Start route, shown only where Start is
  allowed (RBAC mode, a superuser not already viewing as someone, a target that may be viewed as). The Access page
  button is removed, since Pro starts View As from the user page; Start's error redirect and Stop still return to the
  user's Access page.

- **External Tools (P9 9.3): the account-menu link is added.** One `Pro:` line in `dojo/templates/base.html` links
  External Tools in the rail's account menu for any signed-in user (the page's own rule); the `as` form of the url tag
  renders nothing if the Pro route is absent.

- **Jira push errors (P9 9.5): 30-day retention.** Rows not seen for 30 days (by `timestamp`, refreshed on every
  repeat) are purged nightly by `pro-connectors-purge-jira-errors` (`dojo.pro.connectors.tasks.purge_jira_push_errors`,
  03:00) in the single Pro `CELERY_BEAT_SCHEDULE.update` block: bounded batches, idempotent, skipped in read-only
  mode (ProTask). An index on `timestamp` (`pro_connectors.0014_jira_push_error_seen_index`) serves the purge.

- **Query-count tests: pin the Rules listener everywhere.** Every Pro test class that counts queries uses
  `PinnedRulesListenerMixin`, and those that sign in through a session also `PinnedMfaClockMixin` (PROGRESS.md
  "Known flaky tests"). Test-only.

- **Ticket Routing via Jira (P9 9.5, IG:189): a read-mostly Pro overview over the OSS Jira projects.** One row per
  Jira instance and project key, listing the assets and engagements mapped to it that the viewer may see (RBAC on or
  off; archived ones hidden), the key settings read-only as stored (component, push-all, close and reopen behaviour),
  the open push-error count from 9.5, and Edit links to the existing OSS asset and engagement pages. No second,
  Pro-owned Jira configuration model and no writes.

- **Two-Way Sync (P9 9.5, IG:207): OSS `jira_web_hook` stays the only receiver.** The Pro Two-Way Sync card shows
  whether the OSS webhook is enabled (System Settings) and links to the OSS settings and help. No second receiver and
  no login-exempt path.

- **Smart Upload (P9 9.1, IG:190): declined: existing endpoints and locations are not routing rules.** Hosts an
  asset already has as endpoints or locations do not count as host assignments; only explicit host assignments route
  (as built, and as in Pro). No code change.

- **Amazon SNS connector (P9 9.4): declined: no allowed-topic list.** A connector gets no list of allowed topic ARNs;
  rule authors choose the topic, and the connection's IAM policy (`sns:Publish` on the intended topic ARNs, as the
  form recommends) limits where it can publish. No code change.

## Owner answers (2026-12-10)

- **The five rebuilt connectors match Pro's current capabilities.** "Just match current capabilities in the Pro
  version." Each open question takes Pro's documented behaviour (https://docs.defectdojo.com/connectors/toolreference/
  `edgescan/`, `cobalt_io/`, `bugcrowd/`, `black_duck/`, `sonarqube/`, read 2026-12-10; `cobalt/` and `blackduck/`
  answer 404). Where Pro's behaviour cannot be determined the fork keeps what it built, recorded as "Pro behaviour not
  determinable" in connectors-import.md. No Pro demo capture: its sign-in is a POST, which a read-only capture aborts.
  - Edgescan: no Opened After option (removed; a stored date is ignored and dropped on the next save; no Any date
    gate). Login proof kept (non-empty asset listing). Locations: not determinable, kept in the description. Review
    tidy-ups built (a failed listing forgets its asset IDs; 401 says what 403 says; odd multi-asset keys and a second
    key tested).
  - Cobalt.io: Pro's optional Organization Token replaces the Organization ID field. It is a second secret, encrypted
    and write-only (`UpstreamConnector.secret_2`, migration `pro_connectors` 0016, rollback target 0015); blank keeps
    it, All organizations removes it, a move to another host needs both secrets again; the run pins the organization
    whose `GET /orgs` token matches. Affected targets as endpoints and the wont_fix / duplicate mapping: not
    determinable, kept (set on the parsed finding, applied by the OSS importer only).
  - Bugcrowd: Informational and Not Applicable follow Pro's table on import; a submission imported open that turns
    one of them closes only through the reimport, once the state is left out of Submission States (Pro's documented
    rule); the transition itself is not determinable. Location editable (Pro: "Enter https://api.bugcrowd.com in the
    Location field"). Bug URL as an endpoint: not determinable, kept in the description.
  - Black Duck: REMEDIATION_COMPLETE / PATCHED / MITIGATED / IGNORED components are imported (Pro imports "each
    vulnerable BOM component"). The first native sync's re-creation of findings whose severity changed is accepted
    (Pro documents no migration). Pro has no version-pinned records: a pre-3.6.0 version record is skipped by a sync
    while the project record maps to the same asset.
  - SonarCloud: issues by `componentKeys` with `organization`, hotspots by `projectKey` without it, as
    https://sonarcloud.io/api/webservices/list documents (Pro's page names no parameters).

## Owner answers (2026-12-09)

- **No OSS Support page in the fork.** The `support` route, view, template (`dojo/templates/dojo/support.html`), its
  only image and its `.sp` styles are removed; each touched OSS file keeps a one-line `Pro:` marker
  (`dojo/home/urls.py`, `dojo/home/views.py`, `dojo/static/dojo/css/dojo.css`, `unittests/test_os_message.py`,
  `tests/dashboard_test.py`). The Pro sidebar's "License & Support" group goes too: its only item was that page.
  `/support` answers 404 and nothing links to or reverses `support`.
- **The retired "SonarQube API Import" dedupe line stays.** Approved as built: the `Pro:` line in the
  `settings.dist.py` Pro dedupe block keeps `unique_id_from_tool` for that scan type. No code change.
- **SonarQube Server before 10.2 and before 10.0 is supported.** One `api/server/version` read per run; before 10.2
  `componentKeys` / `projectKey`, from 10.2 `components` / `project` (a 400 on the current name retries the legacy
  one); before 10.0 the token as HTTP Basic user with an empty password, from 10.0 bearer with a Basic fallback when
  bearer is refused. connectors-import.md "SonarQube connector".
- **Black Duck review follow-ups (non-blocking) built.** Caps count the items returned as well as `totalCount`;
  a score integer too large for a float is dropped; the bearer token must be 1-8,192 visible ASCII characters.

## Owner answers (2026-12-08)

- **Account menu: no "Get Pro" and no "Book a Pro demo" item.** The OSS item "Get Pro from $100/mo" behind
  `SHOW_PLG_LINK` is removed from `dojo/templates/base.html`; upstream 3.6.0's "Book a Pro demo" replacement is not
  added. One `{# Pro: owner decision 2026-12-08, no Get Pro / Book a Pro demo item #}` marker keeps the next merge
  resolving the same way. The OSS `support` page was left as it was then; it is removed since 2026-12-09 (above).

- **Connectors retired by upstream 3.6.0 come back as native Pro connectors.** SonarQube, Black Duck, Bugcrowd,
  Cobalt.io and Edgescan are rebuilt one slice at a time as native fetchers (`Engine.FETCH`) under
  `dojo/pro/connectors/`, without re-adding the removed OSS API importers; SonarQube first. Vulners stays dropped.
  Existing connectors of these types become usable again when their slice lands. Built: SonarQube, Black Duck
  (connectors-import.md "Black Duck connector"), Bugcrowd (connectors-import.md "Bugcrowd connector"), Cobalt.io
  (connectors-import.md "Cobalt.io connector"), Edgescan (connectors-import.md "Edgescan connector"): all five.

- **Ticket Routing (P9 9.5, IG:189): Jira projects with no project key stay unlisted.** Confirmed as built: a
  `JIRA_Project` row with an empty `project_key` routes nowhere, so Ticket Routing and its counts leave it out. No code
  change.

- **Ticket Routing replaces the Downstream Jira tile's inline mapping list.** The tile no longer lists up to 25
  mappings; it shows summary counts (Issue Tracker Mappings: the project keys of the Jira projects the viewer may see
  on Ticket Routing; Errors: the open push errors the viewer may see) and both link to Ticket Routing for that
  instance. The list's query is gone and the page's query count did not grow.

- **The push-errors page and its counts hide archived Jira projects, like Ticket Routing.** A `JIRA_Project` stamped
  `archived_at` no longer opens its errors page (the same 404 as an unknown key), and its errors leave every count
  (the tile, Ticket Routing's Total Errors, the mapping page).

- **Review leftover: project-only push errors follow the Ticket Routing scope.** An error tied only to a Jira project
  stored with both an asset and an engagement is the engagement's: it needs `Engagement_View`, as the project does on
  Ticket Routing and the errors page gate.

